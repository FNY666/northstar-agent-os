//! Process-lifetime observations only. No stack handles or recovery operations.

use std::{
    sync::Mutex,
    time::{Duration, Instant},
};

use northstar_os_core::process::ProcessId;

use crate::{StackProbe, StackReport, StackState};

static LEDGER: Mutex<Ledger> = Mutex::new(Ledger {
    retained: Vec::new(),
    reclaimed_count: 0,
});

struct Ledger {
    retained: Vec<Record>,
    reclaimed_count: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DisposalCause {
    TaskExited,
    LogicalStop,
    CleanupIncomplete,
    SchedulerDropped,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StackHolder {
    IntentionallyRetainedFiberAllocation,
    MappingAfterUnmapFailure,
    DisposalNotVerified,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RetainedStack {
    pub process: ProcessId,
    pub cause: DisposalCause,
    pub holder: StackHolder,
    pub retained_since: Instant,
    pub retained_for: Duration,
    pub stack: StackReport,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StackSnapshot {
    pub observed_at: Instant,
    pub retained: Vec<RetainedStack>,
    pub retained_count: usize,
    pub reclaimed_count: usize,
}

struct Record {
    process: ProcessId,
    cause: DisposalCause,
    holder: StackHolder,
    at: Instant,
    stack: StackReport,
}

/// A read-only host-process snapshot of disposed scheduler stacks. Live
/// attached tasks are not classified as retained or reclaimed. Entries are
/// append-only for this loaded core/scheduler instance (not persistent storage).
pub fn stack_snapshot() -> StackSnapshot {
    let ledger = LEDGER.lock().unwrap_or_else(|error| error.into_inner());
    let observed_at = Instant::now();
    let retained: Vec<_> = ledger
        .retained
        .iter()
        .map(|record| RetainedStack {
            process: record.process,
            cause: record.cause,
            holder: record.holder,
            retained_since: record.at,
            retained_for: observed_at.saturating_duration_since(record.at),
            stack: record.stack,
        })
        .collect();
    StackSnapshot {
        observed_at,
        retained_count: retained.len(),
        reclaimed_count: ledger.reclaimed_count,
        retained,
    }
}

/// Observes Drop after Fiber disposal, including when dropping a captured value
/// unwinds. A scheduler's lifetime is not the lifetime of these records.
pub(super) struct ObserveDisposal {
    pub process: ProcessId,
    pub cause: DisposalCause,
    pub probe: StackProbe,
}

impl Drop for ObserveDisposal {
    fn drop(&mut self) {
        let mut ledger = LEDGER.lock().unwrap_or_else(|error| error.into_inner());
        let stack = self.probe.report();
        let holder = match stack.state {
            StackState::Unmapped => {
                ledger.reclaimed_count = ledger.reclaimed_count.saturating_add(1);
                return;
            }
            StackState::RetainedLiveFrames => StackHolder::IntentionallyRetainedFiberAllocation,
            StackState::UnmapFailed => StackHolder::MappingAfterUnmapFailure,
            StackState::Mapped => StackHolder::DisposalNotVerified,
        };
        ledger.retained.push(Record {
            process: self.process,
            cause: self.cause,
            holder,
            at: Instant::now(),
            stack,
        });
    }
}
