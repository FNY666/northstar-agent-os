//! Resource declarations and admission checks; no counters, timers or reservations.

use std::{cmp::Ordering, error::Error, fmt, time::Duration};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResourceLimits {
    pub context_tokens: u64,
    pub tool_calls: u64,
    pub wall_time: Duration,
}

/// A trusted host supplies the observed or projected totals, not the agent.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ResourceUsage {
    /// Current occupied context, not lifetime token usage.
    pub context_tokens: u64,
    /// Cumulative counted calls, not a monetary estimate.
    pub tool_calls: u64,
    /// Elapsed since initial `Run`, including any time spent suspended.
    pub wall_time: Duration,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LimitStatus {
    WithinLimit,
    AtLimit,
    Exceeded,
}

impl From<Ordering> for LimitStatus {
    fn from(value: Ordering) -> Self {
        match value {
            Ordering::Less => Self::WithinLimit,
            Ordering::Equal => Self::AtLimit,
            Ordering::Greater => Self::Exceeded,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResourceStatus {
    pub context_tokens: LimitStatus,
    pub tool_calls: LimitStatus,
    pub wall_time: LimitStatus,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResourceLimitExceeded {
    pub status: ResourceStatus,
}

impl fmt::Display for ResourceLimitExceeded {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "resource limit exceeded: {:?}", self.status)
    }
}

impl Error for ResourceLimitExceeded {}

impl ResourceLimits {
    /// Zero and equality are valid caps. The caller supplies post-action totals
    /// using checked arithmetic; this does not reserve or charge anything.
    pub fn admit(&self, projected: &ResourceUsage) -> Result<(), ResourceLimitExceeded> {
        let status = self.status(projected);
        if status.is_exceeded() {
            return Err(ResourceLimitExceeded { status });
        }
        Ok(())
    }

    pub fn status(&self, usage: &ResourceUsage) -> ResourceStatus {
        ResourceStatus {
            context_tokens: usage.context_tokens.cmp(&self.context_tokens).into(),
            tool_calls: usage.tool_calls.cmp(&self.tool_calls).into(),
            wall_time: usage.wall_time.cmp(&self.wall_time).into(),
        }
    }
}

impl ResourceStatus {
    pub fn is_exceeded(&self) -> bool {
        [self.context_tokens, self.tool_calls, self.wall_time].contains(&LimitStatus::Exceeded)
    }
}
