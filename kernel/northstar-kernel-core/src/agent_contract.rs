use super::{KernelError, PrincipalId, TaskId, MAX_TASKS};

pub const MAX_NAMESPACES: usize = 32;
pub const MAX_CAPABILITIES: usize = 128;
pub const ROOT_NAMESPACE_ID: NamespaceId = NamespaceId(1);
pub const DEFAULT_STEP_BUDGET: u64 = 1_000;
pub const DEFAULT_IO_BUDGET: u64 = 1 << 20;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
#[repr(transparent)]
pub struct NamespaceId(u32);

impl NamespaceId {
    pub const fn from_raw(raw: u32) -> Option<Self> {
        if raw == 0 {
            None
        } else {
            Some(Self(raw))
        }
    }

    pub const fn get(self) -> u32 {
        self.0
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
#[repr(transparent)]
pub struct CapabilityHandle(u32);

impl CapabilityHandle {
    pub const fn from_raw(raw: u32) -> Option<Self> {
        if raw == 0 {
            None
        } else {
            Some(Self(raw))
        }
    }

    pub const fn get(self) -> u32 {
        self.0
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(transparent)]
pub struct CapabilityRights(u16);

impl CapabilityRights {
    pub const READ: Self = Self(1 << 0);
    pub const WRITE: Self = Self(1 << 1);
    pub const INVOKE: Self = Self(1 << 2);

    pub const fn from_bits(bits: u16) -> Self {
        Self(bits)
    }
    pub const fn bits(self) -> u16 {
        self.0
    }
    pub const fn contains(self, required: Self) -> bool {
        self.0 & required.0 == required.0
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NamespaceRecord {
    pub id: NamespaceId,
    pub parent: Option<NamespaceId>,
    pub owner: PrincipalId,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CapabilityRecord {
    pub handle: CapabilityHandle,
    pub owner: TaskId,
    pub namespace: NamespaceId,
    pub resource: u64,
    pub rights: CapabilityRights,
    pub revoked: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BudgetRecord {
    pub step_limit: u64,
    pub steps_used: u64,
    pub io_limit: u64,
    pub io_used: u64,
}

impl BudgetRecord {
    pub const DEFAULT: Self = Self {
        step_limit: DEFAULT_STEP_BUDGET,
        steps_used: 0,
        io_limit: DEFAULT_IO_BUDGET,
        io_used: 0,
    };
    pub const fn remaining_steps(self) -> u64 {
        self.step_limit.saturating_sub(self.steps_used)
    }
    pub const fn remaining_io(self) -> u64 {
        self.io_limit.saturating_sub(self.io_used)
    }
}

#[derive(Clone, Copy)]
pub(crate) struct AgentContract {
    namespaces: [Option<NamespaceRecord>; MAX_NAMESPACES],
    capabilities: [Option<CapabilityRecord>; MAX_CAPABILITIES],
    task_namespaces: [NamespaceId; MAX_TASKS],
    budgets: [BudgetRecord; MAX_TASKS],
    next_namespace: u32,
    next_capability: u32,
}

impl AgentContract {
    pub const fn boot(root: PrincipalId) -> Self {
        let mut namespaces = [None; MAX_NAMESPACES];
        namespaces[0] = Some(NamespaceRecord {
            id: ROOT_NAMESPACE_ID,
            parent: None,
            owner: root,
        });
        Self {
            namespaces,
            capabilities: [None; MAX_CAPABILITIES],
            task_namespaces: [ROOT_NAMESPACE_ID; MAX_TASKS],
            budgets: [BudgetRecord::DEFAULT; MAX_TASKS],
            next_namespace: 2,
            next_capability: 1,
        }
    }

    pub fn initialize_task(&mut self, slot: usize, namespace: NamespaceId) {
        self.task_namespaces[slot] = namespace;
        self.budgets[slot] = BudgetRecord::DEFAULT;
    }

    pub fn clear_task(&mut self, slot: usize, task: TaskId) {
        self.task_namespaces[slot] = ROOT_NAMESPACE_ID;
        self.budgets[slot] = BudgetRecord::DEFAULT;
        for record in &mut self.capabilities {
            if record.is_some_and(|cap| cap.owner == task) {
                *record = None;
            }
        }
    }

    pub fn namespace_for(&self, slot: usize) -> NamespaceId {
        self.task_namespaces[slot]
    }
    pub fn budget_for(&self, slot: usize) -> BudgetRecord {
        self.budgets[slot]
    }

    pub fn create_namespace(
        &mut self,
        parent: Option<NamespaceId>,
        owner: PrincipalId,
    ) -> Result<NamespaceId, KernelError> {
        if let Some(parent) = parent {
            if self
                .namespaces
                .iter()
                .flatten()
                .all(|record| record.id != parent)
            {
                return Err(KernelError::NamespaceNotFound);
            }
        }
        let slot = self
            .namespaces
            .iter()
            .position(Option::is_none)
            .ok_or(KernelError::NamespaceTableFull)?;
        let id = NamespaceId(self.next_namespace);
        self.next_namespace = self
            .next_namespace
            .checked_add(1)
            .ok_or(KernelError::IdentifierExhausted)?;
        self.namespaces[slot] = Some(NamespaceRecord { id, parent, owner });
        Ok(id)
    }

    pub fn bind_namespace(
        &mut self,
        slot: usize,
        namespace: NamespaceId,
    ) -> Result<(), KernelError> {
        if self
            .namespaces
            .iter()
            .flatten()
            .all(|record| record.id != namespace)
        {
            return Err(KernelError::NamespaceNotFound);
        }
        self.task_namespaces[slot] = namespace;
        Ok(())
    }

    pub fn issue_capability(
        &mut self,
        owner: TaskId,
        namespace: NamespaceId,
        resource: u64,
        rights: CapabilityRights,
    ) -> Result<CapabilityHandle, KernelError> {
        if self
            .namespaces
            .iter()
            .flatten()
            .all(|record| record.id != namespace)
        {
            return Err(KernelError::NamespaceNotFound);
        }
        if rights.bits() == 0 {
            return Err(KernelError::InvalidCapability);
        }
        let slot = self
            .capabilities
            .iter()
            .position(Option::is_none)
            .ok_or(KernelError::CapabilityTableFull)?;
        let handle = CapabilityHandle(self.next_capability);
        self.next_capability = self
            .next_capability
            .checked_add(1)
            .ok_or(KernelError::IdentifierExhausted)?;
        self.capabilities[slot] = Some(CapabilityRecord {
            handle,
            owner,
            namespace,
            resource,
            rights,
            revoked: false,
        });
        Ok(handle)
    }

    pub fn revoke_capability(&mut self, handle: CapabilityHandle) -> Result<(), KernelError> {
        let record = self
            .capabilities
            .iter_mut()
            .flatten()
            .find(|record| record.handle == handle)
            .ok_or(KernelError::CapabilityNotFound)?;
        record.revoked = true;
        Ok(())
    }

    pub fn consume_capability(
        &mut self,
        slot: usize,
        task: TaskId,
        handle: CapabilityHandle,
        required: CapabilityRights,
        io_bytes: u64,
    ) -> Result<CapabilityRecord, KernelError> {
        let record = self
            .capabilities
            .iter()
            .flatten()
            .copied()
            .find(|record| record.handle == handle)
            .ok_or(KernelError::CapabilityNotFound)?;
        if record.revoked
            || record.owner != task
            || record.namespace != self.task_namespaces[slot]
            || !record.rights.contains(required)
        {
            return Err(KernelError::PermissionDenied);
        }
        let budget = &mut self.budgets[slot];
        if budget.steps_used >= budget.step_limit || io_bytes > budget.remaining_io() {
            return Err(KernelError::BudgetExceeded);
        }
        budget.steps_used += 1;
        budget.io_used += io_bytes;
        Ok(record)
    }

    pub fn set_budget(&mut self, slot: usize, step_limit: u64, io_limit: u64) {
        self.budgets[slot] = BudgetRecord {
            step_limit,
            steps_used: 0,
            io_limit,
            io_used: 0,
        };
    }

    pub fn charge_budget(
        &mut self,
        slot: usize,
        steps: u64,
        io_bytes: u64,
    ) -> Result<BudgetRecord, KernelError> {
        let budget = &mut self.budgets[slot];
        if steps > budget.remaining_steps() || io_bytes > budget.remaining_io() {
            return Err(KernelError::BudgetExceeded);
        }
        budget.steps_used += steps;
        budget.io_used += io_bytes;
        Ok(*budget)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identity_handles_are_stable_and_nonzero() {
        let mut state = AgentContract::boot(PrincipalId(1));
        let namespace = state
            .create_namespace(Some(ROOT_NAMESPACE_ID), PrincipalId(1))
            .unwrap();
        let handle = state
            .issue_capability(TaskId(2), namespace, 0xfeed, CapabilityRights::READ)
            .unwrap();
        assert_eq!(namespace, NamespaceId::from_raw(namespace.get()).unwrap());
        assert_eq!(handle, CapabilityHandle::from_raw(handle.get()).unwrap());
        assert_ne!(namespace.get(), 0);
        assert_ne!(handle.get(), 0);
    }

    #[test]
    fn namespace_and_owner_checks_reject_cross_task_use() {
        let mut state = AgentContract::boot(PrincipalId(1));
        let namespace = state
            .create_namespace(Some(ROOT_NAMESPACE_ID), PrincipalId(1))
            .unwrap();
        state.initialize_task(1, namespace);
        let handle = state
            .issue_capability(TaskId(2), namespace, 7, CapabilityRights::INVOKE)
            .unwrap();
        assert_eq!(
            state.consume_capability(1, TaskId(3), handle, CapabilityRights::INVOKE, 1),
            Err(KernelError::PermissionDenied)
        );
        state.initialize_task(2, ROOT_NAMESPACE_ID);
        assert_eq!(
            state.consume_capability(2, TaskId(2), handle, CapabilityRights::INVOKE, 1),
            Err(KernelError::PermissionDenied)
        );
    }

    #[test]
    fn revocation_and_budget_exhaustion_fail_closed() {
        let mut state = AgentContract::boot(PrincipalId(1));
        state.initialize_task(1, ROOT_NAMESPACE_ID);
        state.set_budget(1, 1, 4);
        let handle = state
            .issue_capability(TaskId(2), ROOT_NAMESPACE_ID, 7, CapabilityRights::READ)
            .unwrap();
        assert!(state
            .consume_capability(1, TaskId(2), handle, CapabilityRights::READ, 4)
            .is_ok());
        assert_eq!(
            state.consume_capability(1, TaskId(2), handle, CapabilityRights::READ, 0),
            Err(KernelError::BudgetExceeded)
        );
        state.revoke_capability(handle).unwrap();
        assert_eq!(
            state.consume_capability(1, TaskId(2), handle, CapabilityRights::READ, 0),
            Err(KernelError::PermissionDenied)
        );
    }
}
