//! Resource policy for governed tables; trusted owners supply enforcement facts.
use std::{sync::Arc, time::Duration};

use crate::{
    permissions::{GrantId, IssuerId},
    process::{IsolationDomainId, ProcessId},
    process_table::{ControllerId, TableError},
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Budget {
    pub cpu: Duration,
    pub memory_bytes: u64,
    pub tool_calls: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BudgetStatus {
    pub limit: Budget,
    pub cpu_used: Duration,
    pub memory_live: u64,
    pub tools_used: u64,
}

impl BudgetStatus {
    pub(crate) fn new(limit: Budget) -> Self {
        Self {
            limit,
            cpu_used: Duration::ZERO,
            memory_live: 0,
            tools_used: 0,
        }
    }

    pub fn cpu_left(self) -> Duration {
        self.limit.cpu.saturating_sub(self.cpu_used)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BudgetScope {
    SetAtSpawn(IsolationDomainId),
    Change(ProcessId),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BudgetActor {
    pub issuer: IssuerId,
    pub controller: ControllerId,
    pub grant: GrantId,
}

#[derive(Debug)]
pub struct BudgetIssuer {
    pub(crate) table: Arc<()>,
    pub(crate) issuer: IssuerId,
}

#[derive(Debug)]
pub struct BudgetAuthority {
    pub(crate) table: Arc<()>,
    pub(crate) scope: BudgetScope,
    pub(crate) actor: BudgetActor,
}

#[derive(Debug)]
pub struct LoosenBudget {
    pub(crate) table: Arc<()>,
    pub(crate) process: ProcessId,
    pub(crate) actor: BudgetActor,
}

impl BudgetIssuer {
    pub fn grant(
        &self,
        grant: GrantId,
        controller: ControllerId,
        scope: BudgetScope,
    ) -> BudgetAuthority {
        BudgetAuthority {
            table: Arc::clone(&self.table),
            scope,
            actor: BudgetActor {
                issuer: self.issuer,
                controller,
                grant,
            },
        }
    }
    pub fn grant_loosen(
        &self,
        grant: GrantId,
        controller: ControllerId,
        process: ProcessId,
    ) -> LoosenBudget {
        LoosenBudget {
            table: Arc::clone(&self.table),
            process,
            actor: BudgetActor {
                issuer: self.issuer,
                controller,
                grant,
            },
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BudgetEvent {
    Set {
        process: ProcessId,
        actor: BudgetActor,
        loosen: Option<GrantId>,
        previous: Option<Budget>,
        next: Budget,
    },
    ToolDenied {
        process: ProcessId,
        limit: u64,
        used: u64,
    },
    CpuSuspended {
        process: ProcessId,
        limit: Duration,
        used: Duration,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BudgetError {
    Table(TableError),
    Denied,
    LoosenRequired,
    NotConfigured,
    MemoryLimit,
    ToolLimit,
    NotRunning,
    AccountingInvariant,
}
impl From<TableError> for BudgetError {
    fn from(error: TableError) -> Self {
        Self::Table(error)
    }
}

#[derive(Debug)]
pub enum BudgetCommitError<E> {
    Policy(BudgetError),
    Journal(E),
}
impl<E> From<BudgetError> for BudgetCommitError<E> {
    fn from(error: BudgetError) -> Self {
        Self::Policy(error)
    }
}
impl<E> From<TableError> for BudgetCommitError<E> {
    fn from(error: TableError) -> Self {
        Self::Policy(error.into())
    }
}
