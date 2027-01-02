use super::{KernelError, MAX_TASKS, PrincipalId, ROOT_PRINCIPAL_ID, TaskId};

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
        if raw == 0 { None } else { Some(Self(raw)) }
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
        if raw == 0 { None } else { Some(Self(raw)) }
    }

    /// Preserve the raw ABI value for kernel validation. Zero remains invalid
    /// because no capability record can contain it, but it must reach dispatch
    /// so the existing invalid-capability audit path records the rejection.
    pub const fn from_dispatch_raw(raw: u32) -> Self {
        Self(raw)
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
    pub issuer: PrincipalId,
    pub parent: Option<CapabilityHandle>,
    pub namespace: NamespaceId,
    pub resource: u64,
    pub rights: CapabilityRights,
    /// `u32::MAX` means unlimited uses; zero means exhausted.
    pub remaining_uses: u32,
    /// Invalid once the owner's logical budget step reaches this value.
    pub expires_at_step: Option<u64>,
    /// Root capabilities start at generation zero; delegated children advance
    /// one generation from their parent.
    pub generation: u64,
    pub revoked: bool,
    pub revoked_generation: Option<u64>,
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

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct AgentContract {
    namespaces: [Option<NamespaceRecord>; MAX_NAMESPACES],
    capabilities: [Option<CapabilityRecord>; MAX_CAPABILITIES],
    deleted_handles: [Option<CapabilityHandle>; MAX_CAPABILITIES],
    deleted_count: usize,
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
            deleted_handles: [None; MAX_CAPABILITIES],
            deleted_count: 0,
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

    pub fn state_digest(&self) -> u64 {
        let mut digest = 0xcbf2_9ce4_8422_2325;
        for record in self.capabilities.iter().flatten() {
            digest = contract_mix(digest, record.handle.get() as u64);
            digest = contract_mix(digest, record.generation);
            digest = contract_mix(digest, record.revoked as u64);
            digest = contract_mix(digest, record.revoked_generation.unwrap_or(u64::MAX));
            digest = contract_mix(digest, record.remaining_uses as u64);
        }
        for budget in &self.budgets {
            digest = contract_mix(digest, budget.steps_used);
            digest = contract_mix(digest, budget.io_used);
        }
        digest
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
        self.issue_capability_with_lineage(
            owner,
            ROOT_PRINCIPAL_ID,
            None,
            namespace,
            resource,
            rights,
            u32::MAX,
        )
    }

    pub fn issue_capability_with_lineage(
        &mut self,
        owner: TaskId,
        issuer: PrincipalId,
        parent: Option<CapabilityHandle>,
        namespace: NamespaceId,
        resource: u64,
        rights: CapabilityRights,
        remaining_uses: u32,
    ) -> Result<CapabilityHandle, KernelError> {
        self.issue_capability_with_lineage_and_expiry(
            owner,
            issuer,
            parent,
            namespace,
            resource,
            rights,
            remaining_uses,
            None,
        )
    }

    pub fn issue_capability_with_lineage_and_expiry(
        &mut self,
        owner: TaskId,
        issuer: PrincipalId,
        parent: Option<CapabilityHandle>,
        namespace: NamespaceId,
        resource: u64,
        rights: CapabilityRights,
        remaining_uses: u32,
        expires_at_step: Option<u64>,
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
        if remaining_uses == 0 {
            return Err(KernelError::InvalidCapability);
        }
        if let Some(parent_handle) = parent {
            let parent_record = self
                .capabilities
                .iter()
                .flatten()
                .find(|record| record.handle == parent_handle)
                .ok_or(KernelError::CapabilityNotFound)?;
            if parent_record.revoked
                || parent_record.remaining_uses == 0
                || parent_record.namespace != namespace
                || !parent_record.rights.contains(rights)
                || parent_record
                    .expires_at_step
                    .zip(expires_at_step)
                    .is_some_and(|(parent_expiry, child_expiry)| child_expiry > parent_expiry)
                || (parent_record.remaining_uses != u32::MAX
                    && (remaining_uses == u32::MAX
                        || remaining_uses > parent_record.remaining_uses))
            {
                return Err(KernelError::PermissionDenied);
            }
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
        let generation = parent
            .and_then(|parent_handle| {
                self.capabilities
                    .iter()
                    .flatten()
                    .find(|record| record.handle == parent_handle)
                    .map(|record| record.generation.saturating_add(1))
            })
            .unwrap_or(0);
        self.capabilities[slot] = Some(CapabilityRecord {
            handle,
            owner,
            issuer,
            parent,
            namespace,
            resource,
            rights,
            remaining_uses,
            expires_at_step,
            generation,
            revoked: false,
            revoked_generation: None,
        });
        Ok(handle)
    }

    pub fn delegate_capability(
        &mut self,
        caller: TaskId,
        issuer: PrincipalId,
        parent: CapabilityHandle,
        owner: TaskId,
        rights: CapabilityRights,
        remaining_uses: u32,
        now_step: u64,
    ) -> Result<CapabilityHandle, KernelError> {
        if remaining_uses == 0 {
            return Err(KernelError::InvalidCapability);
        }
        let parent_record = self
            .capabilities
            .iter()
            .flatten()
            .copied()
            .find(|record| record.handle == parent)
            .ok_or(KernelError::CapabilityNotFound)?;
        if parent_record.revoked
            || parent_record.owner != caller
            || parent_record.remaining_uses == 0
            || parent_record
                .expires_at_step
                .is_some_and(|expires_at| now_step >= expires_at)
        {
            return Err(KernelError::PermissionDenied);
        }
        let child_expiry = parent_record.expires_at_step;
        let child = self.issue_capability_with_lineage_and_expiry(
            owner,
            issuer,
            Some(parent),
            parent_record.namespace,
            parent_record.resource,
            rights,
            remaining_uses,
            child_expiry,
        )?;
        if parent_record.remaining_uses != u32::MAX {
            let live_parent = self
                .capabilities
                .iter_mut()
                .flatten()
                .find(|record| record.handle == parent)
                .ok_or(KernelError::CapabilityNotFound)?;
            live_parent.remaining_uses = live_parent.remaining_uses.saturating_sub(1);
        }
        Ok(child)
    }

    /// Remove a capability and every descendant in its lineage. Deletion is
    /// terminal for the whole subtree and records every removed handle in the
    /// bounded tombstone ring.
    pub fn capability_record(&self, handle: CapabilityHandle) -> Option<CapabilityRecord> {
        self.capabilities
            .iter()
            .flatten()
            .copied()
            .find(|record| record.handle == handle)
    }

    pub fn was_deleted(&self, handle: CapabilityHandle) -> bool {
        self.deleted_handles
            .iter()
            .flatten()
            .any(|deleted| *deleted == handle)
    }

    pub fn delete_capability(&mut self, handle: CapabilityHandle) -> Result<(), KernelError> {
        let root_slot = self
            .capabilities
            .iter()
            .position(|record| record.is_some_and(|record| record.handle == handle))
            .ok_or(KernelError::CapabilityNotFound)?;
        if self.capabilities[root_slot].is_some_and(|record| record.revoked) {
            return Err(KernelError::PermissionDenied);
        }
        let mut to_delete = [false; MAX_CAPABILITIES];
        to_delete[root_slot] = true;
        loop {
            let mut changed = false;
            for index in 0..self.capabilities.len() {
                if to_delete[index] {
                    continue;
                }
                let Some(candidate) = self.capabilities[index] else {
                    continue;
                };
                let is_descendant = candidate.parent.is_some_and(|parent| {
                    self.capabilities.iter().enumerate().any(|(ancestor_index, record)| {
                        to_delete[ancestor_index]
                            && record.is_some_and(|ancestor| ancestor.handle == parent)
                    })
                });
                if is_descendant {
                    to_delete[index] = true;
                    changed = true;
                }
            }
            if !changed {
                break;
            }
        }
        for index in 0..self.capabilities.len() {
            if !to_delete[index] {
                continue;
            }
            if let Some(record) = self.capabilities[index].take() {
                self.deleted_handles[self.deleted_count % MAX_CAPABILITIES] = Some(record.handle);
                self.deleted_count = self.deleted_count.saturating_add(1);
            }
        }
        Ok(())
    }

    pub fn revoke_capability(&mut self, handle: CapabilityHandle) -> Result<(), KernelError> {
        let revocation_generation = self
            .capabilities
            .iter()
            .flatten()
            .find(|record| record.handle == handle)
            .ok_or(KernelError::CapabilityNotFound)?
            .generation;
        let record = self
            .capabilities
            .iter_mut()
            .flatten()
            .find(|record| record.handle == handle)
            .ok_or(KernelError::CapabilityNotFound)?;
        if record.revoked {
            return Err(KernelError::PermissionDenied);
        }
        record.revoked = true;
        record.revoked_generation = Some(revocation_generation);
        loop {
            let mut changed = false;
            for index in 0..self.capabilities.len() {
                let should_revoke = self.capabilities[index].is_some_and(|candidate| {
                    !candidate.revoked
                        && candidate.parent.is_some_and(|parent| {
                            self.capabilities
                                .iter()
                                .flatten()
                                .any(|ancestor| ancestor.handle == parent && ancestor.revoked)
                        })
                });
                if should_revoke {
                    let record = self.capabilities[index]
                        .as_mut()
                        .expect("capability record checked above");
                    record.revoked = true;
                    record.revoked_generation = Some(revocation_generation);
                    changed = true;
                }
            }
            if !changed {
                break;
            }
        }
        Ok(())
    }

    pub fn consume_capability(
        &mut self,
        slot: usize,
        task: TaskId,
        handle: CapabilityHandle,
        required: CapabilityRights,
        io_bytes: u64,
        now_step: u64,
    ) -> Result<CapabilityRecord, KernelError> {
        self.consume_capability_inner(slot, task, handle, None, required, io_bytes, now_step)
    }

    /// Authorize and consume a token for one specific kernel object.
    ///
    /// The object identifier is checked before any budget or one-shot mutation,
    /// so a cross-object attempt is fail-closed with zero side effects.
    pub fn consume_capability_for_resource(
        &mut self,
        slot: usize,
        task: TaskId,
        handle: CapabilityHandle,
        resource: u64,
        required: CapabilityRights,
        io_bytes: u64,
        now_step: u64,
    ) -> Result<CapabilityRecord, KernelError> {
        self.consume_capability_inner(
            slot,
            task,
            handle,
            Some(resource),
            required,
            io_bytes,
            now_step,
        )
    }

    fn consume_capability_inner(
        &mut self,
        slot: usize,
        task: TaskId,
        handle: CapabilityHandle,
        resource: Option<u64>,
        required: CapabilityRights,
        io_bytes: u64,
        now_step: u64,
    ) -> Result<CapabilityRecord, KernelError> {
        let record = self
            .capabilities
            .iter()
            .flatten()
            .copied()
            .find(|record| record.handle == handle)
            .ok_or(KernelError::CapabilityNotFound)?;
        if record.revoked
            || record.revoked_generation.is_some()
            || record.owner != task
            || record.namespace != self.task_namespaces[slot]
            || resource.is_some_and(|requested| requested != record.resource)
            || !record.rights.contains(required)
            || record.remaining_uses == 0
            || record
                .expires_at_step
                .is_some_and(|expires_at| now_step >= expires_at)
        {
            return Err(KernelError::PermissionDenied);
        }
        let budget = &mut self.budgets[slot];
        if budget.steps_used >= budget.step_limit || io_bytes > budget.remaining_io() {
            return Err(KernelError::BudgetExceeded);
        }
        budget.steps_used += 1;
        budget.io_used += io_bytes;
        if record.remaining_uses != u32::MAX {
            let live = self
                .capabilities
                .iter_mut()
                .flatten()
                .find(|live| live.handle == handle)
                .ok_or(KernelError::CapabilityNotFound)?;
            live.remaining_uses = live.remaining_uses.saturating_sub(1);
        }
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

/// Run the architecture-neutral minimum capability contract.
///
/// This pure safe-Rust oracle is consumed by native tests and the AArch64
/// boot proof. It has no irreversible effect operation: only issue,
/// attenuating delegation, object-bound authorization, and fail-closed
/// rejection are exercised.
pub fn minimal_capability_closed_loop() -> bool {
    let mut state = AgentContract::boot(PrincipalId(1));
    for slot in 1..=4 {
        state.initialize_task(slot, ROOT_NAMESPACE_ID);
    }

    let forged = CapabilityHandle::from_dispatch_raw(0xdead_beef);
    if state
        .consume_capability_for_resource(
            1, TaskId(2), forged, 0x100, CapabilityRights::READ, 1, 0,
        )
        .is_ok()
    {
        return false;
    }

    let parent = match state.issue_capability_with_lineage(
        TaskId(2),
        PrincipalId(1),
        None,
        ROOT_NAMESPACE_ID,
        0x100,
        CapabilityRights::from_bits(CapabilityRights::READ.bits() | CapabilityRights::INVOKE.bits()),
        4,
    ) {
        Ok(handle) => handle,
        Err(_) => return false,
    };
    let child = match state.delegate_capability(
        TaskId(2), PrincipalId(1), parent, TaskId(3), CapabilityRights::READ, 2, 0,
    ) {
        Ok(handle) => handle,
        Err(_) => return false,
    };
    if state
        .delegate_capability(
            TaskId(3),
            PrincipalId(1),
            child,
            TaskId(4),
            CapabilityRights::from_bits(CapabilityRights::READ.bits() | CapabilityRights::INVOKE.bits()),
            1,
            0,
        )
        .is_ok()
    {
        return false;
    }
    let grandchild = match state.delegate_capability(
        TaskId(3), PrincipalId(1), child, TaskId(4), CapabilityRights::READ, 1, 0,
    ) {
        Ok(handle) => handle,
        Err(_) => return false,
    };
    if state.capability_record(child).is_none_or(|record| record.generation != 1)
        || state
            .capability_record(grandchild)
            .is_none_or(|record| record.generation != 2)
    {
        return false;
    }

    let before = state.budget_for(1);
    if state
        .consume_capability_for_resource(
            1, TaskId(3), child, 0x200, CapabilityRights::READ, 1, 0,
        )
        .is_ok()
        || state.budget_for(1) != before
    {
        return false;
    }
    if state
        .consume_capability_for_resource(
            1, TaskId(2), child, 0x100, CapabilityRights::READ, 1, 0,
        )
        .is_ok()
    {
        return false;
    }
    if state
        .consume_capability_for_resource(
            1, TaskId(3), child, 0x100, CapabilityRights::READ, 1, 0,
        )
        .is_err()
    {
        return false;
    }
    if state.revoke_capability(parent).is_err() {
        return false;
    }
    let after_revoke = state.state_digest();
    if state
        .consume_capability_for_resource(
            1, TaskId(4), grandchild, 0x100, CapabilityRights::READ, 1, 0,
        )
        .is_ok()
        || state.state_digest() != after_revoke
    {
        return false;
    }
    state
        .capability_record(grandchild)
        .is_some_and(|record| record.revoked_generation == Some(0))
}

fn contract_mix(state: u64, value: u64) -> u64 {
    state
        .wrapping_add(value ^ 0x9e37_79b9_7f4a_7c15)
        .rotate_left(17)
        .wrapping_mul(0x1000_0000_01b3)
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
    fn minimum_capability_closed_loop_is_fail_closed() {
        assert!(minimal_capability_closed_loop());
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
            state.consume_capability(1, TaskId(3), handle, CapabilityRights::INVOKE, 1, 0),
            Err(KernelError::PermissionDenied)
        );
        state.initialize_task(2, ROOT_NAMESPACE_ID);
        assert_eq!(
            state.consume_capability(2, TaskId(2), handle, CapabilityRights::INVOKE, 1, 0),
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
        assert!(
            state
                .consume_capability(1, TaskId(2), handle, CapabilityRights::READ, 4, 0)
                .is_ok()
        );
        assert_eq!(
            state.consume_capability(1, TaskId(2), handle, CapabilityRights::READ, 0, 0),
            Err(KernelError::BudgetExceeded)
        );
        state.revoke_capability(handle).unwrap();
        assert_eq!(
            state.consume_capability(1, TaskId(2), handle, CapabilityRights::READ, 0, 0),
            Err(KernelError::PermissionDenied)
        );
    }

    #[test]
    fn deleting_parent_cascades_to_child_and_grandchild_but_not_sibling() {
        let mut state = AgentContract::boot(PrincipalId(1));
        state.initialize_task(1, ROOT_NAMESPACE_ID);
        let parent = state
            .issue_capability(TaskId(2), ROOT_NAMESPACE_ID, 0xAB, CapabilityRights::READ)
            .unwrap();
        let child = state
            .issue_capability_with_lineage(
                TaskId(3),
                PrincipalId(1),
                Some(parent),
                ROOT_NAMESPACE_ID,
                0xAB,
                CapabilityRights::READ,
                u32::MAX,
            )
            .unwrap();
        let grandchild = state
            .issue_capability_with_lineage(
                TaskId(4), PrincipalId(1), Some(child), ROOT_NAMESPACE_ID, 0xAB,
                CapabilityRights::READ, u32::MAX,
            )
            .unwrap();
        let sibling = state
            .issue_capability(TaskId(5), ROOT_NAMESPACE_ID, 0xCD, CapabilityRights::READ)
            .unwrap();
        state.delete_capability(parent).unwrap();
        for handle in [parent, child, grandchild] {
            assert!(state.capability_record(handle).is_none());
            assert!(state.was_deleted(handle));
            assert_eq!(
                state.consume_capability(1, TaskId(3), handle, CapabilityRights::READ, 0, 0),
                Err(KernelError::CapabilityNotFound)
            );
        }
        assert_eq!(
            state.consume_capability(1, TaskId(5), sibling, CapabilityRights::READ, 0, 0)
                .map(|record| record.handle),
            Ok(sibling)
        );
        assert_eq!(
            state.delete_capability(parent),
            Err(KernelError::CapabilityNotFound)
        );
    }

    #[test]
    fn expiry_fails_before_budget_or_use_mutation() {
        let mut state = AgentContract::boot(PrincipalId(1));
        state.initialize_task(1, ROOT_NAMESPACE_ID);
        state.set_budget(1, 4, 10);
        let handle = state
            .issue_capability_with_lineage_and_expiry(
                TaskId(2),
                PrincipalId(1),
                None,
                ROOT_NAMESPACE_ID,
                0x77,
                CapabilityRights::READ,
                u32::MAX,
                Some(1),
            )
            .unwrap();
        assert_eq!(
            state.consume_capability(1, TaskId(2), handle, CapabilityRights::READ, 3, 1),
            Err(KernelError::PermissionDenied)
        );
        assert_eq!(state.budget_for(1).steps_used, 0);
        assert_eq!(state.budget_for(1).io_used, 0);
    }

    #[test]
    fn zero_use_and_exhausted_credentials_cannot_be_issued_or_delegated() {
        let mut state = AgentContract::boot(PrincipalId(1));
        assert_eq!(
            state.issue_capability_with_lineage(
                TaskId(2), PrincipalId(1), None, ROOT_NAMESPACE_ID, 1,
                CapabilityRights::READ, 0,
            ),
            Err(KernelError::InvalidCapability)
        );
        let parent = state
            .issue_capability_with_lineage(
                TaskId(2), PrincipalId(1), None, ROOT_NAMESPACE_ID, 1,
                CapabilityRights::READ, 1,
            )
            .unwrap();
        assert_eq!(
            state.delegate_capability(
                TaskId(2), PrincipalId(1), parent, TaskId(3), CapabilityRights::READ, 0, 0,
            ),
            Err(KernelError::InvalidCapability)
        );
        let child = state
            .delegate_capability(
                TaskId(2), PrincipalId(1), parent, TaskId(3), CapabilityRights::READ, 1, 0,
            )
            .unwrap();
        assert_eq!(state.capability_record(parent).unwrap().remaining_uses, 0);
        assert_eq!(
            state.delegate_capability(
                TaskId(2), PrincipalId(1), parent, TaskId(4), CapabilityRights::READ, 1, 0,
            ),
            Err(KernelError::PermissionDenied)
        );
        assert_eq!(
            state.delegate_capability(
                TaskId(3), PrincipalId(1), child, TaskId(4), CapabilityRights::READ, 0, 0,
            ),
            Err(KernelError::InvalidCapability)
        );
    }

    #[test]
    fn one_shot_succeeds_once_then_fails_closed() {
        let mut state = AgentContract::boot(PrincipalId(1));
        state.initialize_task(1, ROOT_NAMESPACE_ID);
        state.set_budget(1, 4, 10);
        let handle = state
            .issue_capability_with_lineage(
                TaskId(2),
                PrincipalId(1),
                None,
                ROOT_NAMESPACE_ID,
                0x88,
                CapabilityRights::READ,
                1,
            )
            .unwrap();
        assert!(
            state
                .consume_capability(1, TaskId(2), handle, CapabilityRights::READ, 2, 0)
                .is_ok()
        );
        assert_eq!(
            state.consume_capability(1, TaskId(2), handle, CapabilityRights::READ, 2, 1),
            Err(KernelError::PermissionDenied)
        );
        assert_eq!(state.budget_for(1).steps_used, 1);
        assert_eq!(state.budget_for(1).io_used, 2);
    }

    #[test]
    fn delegation_inherits_parent_expiry_and_rejects_extension() {
        let mut state = AgentContract::boot(PrincipalId(1));
        state.initialize_task(1, ROOT_NAMESPACE_ID);
        let parent = state
            .issue_capability_with_lineage_and_expiry(
                TaskId(2),
                PrincipalId(1),
                None,
                ROOT_NAMESPACE_ID,
                0x99,
                CapabilityRights::READ,
                u32::MAX,
                Some(5),
            )
            .unwrap();
        assert_eq!(
            state.issue_capability_with_lineage_and_expiry(
                TaskId(3),
                PrincipalId(1),
                Some(parent),
                ROOT_NAMESPACE_ID,
                0x99,
                CapabilityRights::READ,
                1,
                Some(6),
            ),
            Err(KernelError::PermissionDenied)
        );
        let child = state
            .delegate_capability(
                TaskId(2),
                PrincipalId(1),
                parent,
                TaskId(3),
                CapabilityRights::READ,
                1,
                0,
            )
            .unwrap();
        let child_record = state
            .capabilities
            .iter()
            .flatten()
            .find(|record| record.handle == child)
            .copied()
            .unwrap();
        assert_eq!(child_record.expires_at_step, Some(5));
    }

    #[test]
    fn revoking_parent_recursively_revokes_descendants() {
        let mut state = AgentContract::boot(PrincipalId(1));
        let parent = state
            .issue_capability(TaskId(2), ROOT_NAMESPACE_ID, 0xAA, CapabilityRights::READ)
            .unwrap();
        let child = state
            .issue_capability_with_lineage(
                TaskId(3),
                PrincipalId(1),
                Some(parent),
                ROOT_NAMESPACE_ID,
                0xAA,
                CapabilityRights::READ,
                u32::MAX,
            )
            .unwrap();
        let grandchild = state
            .issue_capability_with_lineage(
                TaskId(4),
                PrincipalId(1),
                Some(child),
                ROOT_NAMESPACE_ID,
                0xAA,
                CapabilityRights::READ,
                u32::MAX,
            )
            .unwrap();
        state.revoke_capability(parent).unwrap();
        for handle in [parent, child, grandchild] {
            assert!(
                state
                    .capabilities
                    .iter()
                    .flatten()
                    .find(|record| record.handle == handle)
                    .is_some_and(|record| record.revoked)
            );
        }
    }

    #[test]
    fn delegation_is_attenuated_and_parent_one_shot_is_consumed() {
        let mut state = AgentContract::boot(PrincipalId(1));
        state.initialize_task(1, ROOT_NAMESPACE_ID);
        state.initialize_task(2, ROOT_NAMESPACE_ID);
        let parent = state
            .issue_capability_with_lineage(
                TaskId(2),
                PrincipalId(1),
                None,
                ROOT_NAMESPACE_ID,
                0x55,
                CapabilityRights::READ,
                1,
            )
            .unwrap();
        let child = state
            .delegate_capability(
                TaskId(2),
                PrincipalId(1),
                parent,
                TaskId(3),
                CapabilityRights::READ,
                1,
                0,
            )
            .unwrap();
        let child_record = state
            .consume_capability(2, TaskId(3), child, CapabilityRights::READ, 0, 0)
            .unwrap();
        assert_eq!(child_record.parent, Some(parent));
        assert_eq!(child_record.issuer, PrincipalId(1));
        assert_eq!(
            state.delegate_capability(
                TaskId(2),
                PrincipalId(1),
                parent,
                TaskId(3),
                CapabilityRights::READ,
                1,
                0,
            ),
            Err(KernelError::PermissionDenied)
        );
    }
}
