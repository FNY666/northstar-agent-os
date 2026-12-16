//! Versioned typed records in the same anchored journal as shutdown receipts.
use crate::{
    audit_chain::{AuditError, Hash, ReceiptAudit},
    budget_journal::{self, BudgetRecord},
};
use northstar_os_core::{
    budget::{BudgetEvent, BudgetStatus},
    process::ProcessId,
};
use northstar_os_scheduler::multi::MeterEvent;
use std::{
    collections::{HashMap, HashSet},
    num::NonZeroU64,
    time::Duration,
};

const PREFIX: &[u8] = b"Northstar SMP v1\0";
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct BudgetKey {
    pub session: Hash,
    pub process: ProcessId,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LedgerEvent {
    Policy(BudgetEvent),
    Place(ProcessId, usize),
    Steal(ProcessId, usize, usize),
    Migrate(ProcessId, usize, usize),
    Begin(ProcessId, usize, u64),
    Charge(MeterEvent),
    Tool(ProcessId, u64),
    Inherit(ProcessId, BudgetKey),
    Seal(u64),
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LedgerRecord {
    pub session: Hash,
    pub event: LedgerEvent,
}
fn entry(session: Hash, event: LedgerEvent) -> Vec<u8> {
    use LedgerEvent::*;
    let mut out = PREFIX.to_vec();
    out.extend(session);
    let (tag, words): (u8, Vec<u64>) = match event {
        Policy(event) => {
            out.push(1);
            out.extend(budget_journal::encode(BudgetRecord { session, event }));
            return out;
        }
        Place(id, cpu) => (2, vec![id.0.get(), cpu as u64]),
        Steal(id, from, to) => (3, vec![id.0.get(), from as u64, to as u64]),
        Migrate(id, from, to) => (4, vec![id.0.get(), from as u64, to as u64]),
        Charge(MeterEvent::Charge {
            process,
            cpu,
            turn,
            delta,
            total,
            suspended,
        }) => (
            5,
            vec![
                process.0.get(),
                cpu as u64,
                turn,
                delta.as_secs(),
                delta.subsec_nanos().into(),
                total.as_secs(),
                total.subsec_nanos().into(),
                suspended.into(),
            ],
        ),
        Begin(id, cpu, turn) => (9, vec![id.0.get(), cpu as u64, turn]),
        Charge(_) => unreachable!("handoff has distinct entries"),
        Tool(id, used) => (6, vec![id.0.get(), used]),
        Inherit(id, prior) => {
            out.push(7);
            out.extend(id.0.get().to_be_bytes());
            out.extend(prior.session);
            out.extend(prior.process.0.get().to_be_bytes());
            return out;
        }
        Seal(count) => (8, vec![count]),
    };
    out.push(tag);
    for word in words {
        out.extend(word.to_be_bytes());
    }
    out
}
fn decode(mut b: &[u8]) -> Option<LedgerRecord> {
    fn take<const N: usize>(b: &mut &[u8]) -> Option<[u8; N]> {
        let (head, tail) = b.split_at_checked(N)?;
        *b = tail;
        head.try_into().ok()
    }
    fn word(b: &mut &[u8]) -> Option<u64> {
        Some(u64::from_be_bytes(take(b)?))
    }
    fn id(b: &mut &[u8]) -> Option<ProcessId> {
        Some(ProcessId(NonZeroU64::new(word(b)?)?))
    }
    fn cpu(b: &mut &[u8]) -> Option<usize> {
        usize::try_from(word(b)?).ok()
    }
    fn duration(b: &mut &[u8]) -> Option<Duration> {
        let secs = word(b)?;
        let ns = word(b)?;
        (ns < 1_000_000_000).then(|| Duration::new(secs, ns as u32))
    }
    let session = take(&mut b)?;
    let [tag] = take(&mut b)?;
    let event = match tag {
        1 => {
            let policy = budget_journal::decode(b)?;
            if policy.session != session {
                return None;
            }
            b = &[];
            LedgerEvent::Policy(policy.event)
        }
        2 => LedgerEvent::Place(id(&mut b)?, cpu(&mut b)?),
        3 => LedgerEvent::Steal(id(&mut b)?, cpu(&mut b)?, cpu(&mut b)?),
        4 => LedgerEvent::Migrate(id(&mut b)?, cpu(&mut b)?, cpu(&mut b)?),
        5 => LedgerEvent::Charge(MeterEvent::Charge {
            process: id(&mut b)?,
            cpu: cpu(&mut b)?,
            turn: word(&mut b)?,
            delta: duration(&mut b)?,
            total: duration(&mut b)?,
            suspended: match word(&mut b)? {
                0 => false,
                1 => true,
                _ => return None,
            },
        }),
        6 => LedgerEvent::Tool(id(&mut b)?, word(&mut b)?),
        7 => LedgerEvent::Inherit(
            id(&mut b)?,
            BudgetKey {
                session: take(&mut b)?,
                process: id(&mut b)?,
            },
        ),
        8 => LedgerEvent::Seal(word(&mut b)?),
        9 => LedgerEvent::Begin(id(&mut b)?, cpu(&mut b)?, word(&mut b)?),
        _ => return None,
    };
    b.is_empty().then_some(LedgerRecord { session, event })
}
pub(crate) fn commit(
    audit: &mut ReceiptAudit,
    session: Hash,
    events: &[LedgerEvent],
) -> Result<(), AuditError> {
    let entries: Vec<_> = events.iter().map(|&e| entry(session, e)).collect();
    assert!(entries.iter().all(|entry| entry.len() <= 256));
    audit.commit(&entries.iter().map(Vec::as_slice).collect::<Vec<_>>())?;
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecoveredBudget {
    pub status: BudgetStatus,
    pub last_cpu: Option<usize>,
    pub turns: u64,
    pub unresolved_dispatch: bool,
}
#[derive(Default)]
pub struct BudgetRecovery {
    budgets: HashMap<BudgetKey, RecoveredBudget>,
    inherited: HashSet<BudgetKey>,
    inherit_dest: HashSet<BudgetKey>,
    in_flight: HashMap<BudgetKey, u64>,
    sealed: HashSet<Hash>,
    records: Vec<LedgerRecord>,
}
impl BudgetRecovery {
    pub fn get(&self, key: BudgetKey) -> Option<RecoveredBudget> {
        let mut restored = self.budgets.get(&key).copied()?;
        if self.in_flight.contains_key(&key) {
            // CPU consumption between intent and sample cannot be reconstructed.
            // Fail closed; this is debt, not a fabricated measurement.
            restored.status.cpu_used = restored.status.cpu_used.max(restored.status.limit.cpu);
            restored.unresolved_dispatch = true;
        }
        Some(restored)
    }
    pub fn records(&self) -> &[LedgerRecord] {
        &self.records
    }
    pub fn is_sealed(&self, session: Hash) -> bool {
        self.sealed.contains(&session)
    }
    pub(crate) fn available(&self, key: BudgetKey) -> Option<RecoveredBudget> {
        if self.inherited.contains(&key) {
            return None;
        }
        self.get(key).filter(|b| b.last_cpu.is_some())
    }
    fn apply(&mut self, record: LedgerRecord, pending: &mut Option<LedgerRecord>) -> Option<()> {
        use LedgerEvent::*;
        let LedgerRecord { session, event } = record;
        if self.sealed.contains(&session) {
            return None;
        }
        let key = |process| BudgetKey { session, process };
        if let Some(stolen) = pending.take() {
            let Steal(id, from, to) = stolen.event else {
                return None;
            };
            if stolen.session != session || event != Migrate(id, from, to) {
                return None;
            }
        } else if matches!(event, Migrate(..)) {
            return None;
        }
        match event {
            Policy(BudgetEvent::Set {
                process,
                previous: None,
                next,
                loosen: None,
                ..
            }) => {
                if self
                    .budgets
                    .insert(
                        key(process),
                        RecoveredBudget {
                            status: BudgetStatus {
                                limit: next,
                                cpu_used: Duration::ZERO,
                                tools_used: 0,
                                memory_live: 0,
                            },
                            last_cpu: None,
                            turns: 0,
                            unresolved_dispatch: false,
                        },
                    )
                    .is_some()
                {
                    return None;
                }
            }
            Policy(BudgetEvent::Set {
                process,
                previous: Some(old),
                next,
                loosen,
                ..
            }) => {
                let b = self.budgets.get_mut(&key(process))?;
                let raises = next.cpu > old.cpu
                    || next.tool_calls > old.tool_calls
                    || next.memory_bytes > old.memory_bytes;
                if self.in_flight.contains_key(&key(process))
                    || b.status.limit != old
                    || raises != loosen.is_some()
                {
                    return None;
                }
                b.status.limit = next;
            }
            Policy(BudgetEvent::ToolDenied {
                process,
                limit,
                used,
            }) => {
                let b = self.budgets.get(&key(process))?;
                if limit != b.status.limit.tool_calls || used != b.status.tools_used || used < limit
                {
                    return None;
                }
            }
            Policy(_) => return None,
            Place(id, cpu) => {
                let b = self.budgets.get_mut(&key(id))?;
                if b.last_cpu.replace(cpu).is_some() {
                    return None;
                }
            }
            Steal(id, from, to) => {
                if self.in_flight.contains_key(&key(id))
                    || from == to
                    || self.budgets.get(&key(id))?.last_cpu != Some(from)
                {
                    return None;
                }
                *pending = Some(record);
            }
            Migrate(id, _, to) => self.budgets.get_mut(&key(id))?.last_cpu = Some(to),
            Begin(id, cpu, turn) => {
                let b = self.budgets.get(&key(id))?;
                if b.last_cpu != Some(cpu)
                    || b.turns.checked_add(1)? != turn
                    || b.status.cpu_left().is_zero()
                    || self.in_flight.insert(key(id), turn).is_some()
                {
                    return None;
                }
            }
            Charge(MeterEvent::Charge {
                process,
                cpu,
                turn,
                delta,
                total,
                suspended,
            }) => {
                let b = self.budgets.get_mut(&key(process))?;
                if self.in_flight.remove(&key(process)) != Some(turn)
                    || b.last_cpu != Some(cpu)
                    || b.turns.checked_add(1)? != turn
                    || b.status.cpu_used.saturating_add(delta) != total
                    || b.status.cpu_left().is_zero()
                    || (suspended && total < b.status.limit.cpu)
                {
                    return None;
                }
                b.turns = turn;
                b.status.cpu_used = total;
            }
            Charge(_) => return None,
            Tool(id, used) => {
                let b = self.budgets.get_mut(&key(id))?;
                if self.in_flight.contains_key(&key(id))
                    || b.status.tools_used.checked_add(1)? != used
                    || used > b.status.limit.tool_calls
                {
                    return None;
                }
                b.status.tools_used = used;
            }
            Inherit(id, prior) => {
                if prior.session == session
                    || self.in_flight.contains_key(&key(id))
                    || !self.inherit_dest.insert(key(id))
                {
                    return None;
                }
                let old = self.available(prior)?;
                let new = self.budgets.get_mut(&key(id))?;
                if new.turns != 0
                    || new.status.cpu_used != Duration::ZERO
                    || new.status.tools_used != 0
                    || new.status.limit != old.status.limit
                {
                    return None;
                }
                new.status.cpu_used = old.status.cpu_used;
                new.status.tools_used = old.status.tools_used;
                self.inherited.insert(prior);
            }
            Seal(count) => {
                if self.in_flight.keys().any(|k| k.session == session)
                    || self.budgets.keys().filter(|k| k.session == session).count() as u64 != count
                {
                    return None;
                }
                self.sealed.insert(session);
            }
        }
        self.records.push(record);
        Some(())
    }
}

/// The one restore reader. Returns no state unless both the independent anchor
/// and the ordered, typed budget transitions verify. Never replays side effects.
pub fn restore_budgets(audit: &mut ReceiptAudit) -> Result<BudgetRecovery, AuditError> {
    let mut recovery = BudgetRecovery::default();
    let mut pending = None;
    let mut invalid = false;
    audit.verified_small_records(|bytes| {
        if let Some(body) = bytes.strip_prefix(PREFIX) {
            if decode(body)
                .and_then(|r| recovery.apply(r, &mut pending))
                .is_none()
            {
                invalid = true;
            }
        } else if pending.is_some() {
            invalid = true;
        }
    })?;
    if invalid || pending.is_some() || recovery.budgets.values().any(|b| b.last_cpu.is_none()) {
        return Err(AuditError::InvalidChain);
    }
    Ok(recovery)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit_chain::HostAnchor;
    use northstar_os_core::{
        budget::{Budget, BudgetActor},
        permissions::{GrantId, IssuerId},
        process_table::ControllerId,
    };
    use std::fs;
    use std::os::unix::fs::DirBuilderExt;

    #[test]
    fn replay_rejects_a_duplicate_sample_even_in_an_intact_anchored_chain() {
        let root =
            std::env::temp_dir().join(format!("northstar-task14-duplicate-{}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        fs::DirBuilder::new()
            .mode(0o700)
            .create(root.join("anchor"))
            .unwrap();
        fs::DirBuilder::new()
            .mode(0o700)
            .create(root.join("journal"))
            .unwrap();
        let mut audit = ReceiptAudit::create(
            root.join("journal/log"),
            HostAnchor::lock(root.join("anchor")).unwrap(),
        )
        .unwrap();
        let one = NonZeroU64::new(1).unwrap();
        let process = ProcessId(one);
        let session = [3; 32];
        let grant = LedgerEvent::Policy(BudgetEvent::Set {
            process,
            actor: BudgetActor {
                issuer: IssuerId(one),
                controller: ControllerId(one),
                grant: GrantId(one),
            },
            loosen: None,
            previous: None,
            next: Budget {
                cpu: Duration::from_secs(1),
                memory_bytes: 0,
                tool_calls: 0,
            },
        });
        let sample = LedgerEvent::Charge(MeterEvent::Charge {
            process,
            cpu: 0,
            turn: 1,
            delta: Duration::from_millis(1),
            total: Duration::from_millis(1),
            suspended: false,
        });
        commit(
            &mut audit,
            session,
            &[
                grant,
                LedgerEvent::Place(process, 0),
                LedgerEvent::Begin(process, 0, 1),
                sample,
                sample,
            ],
        )
        .unwrap();
        assert_eq!(audit.verify().unwrap().entries, 5);
        assert!(matches!(
            restore_budgets(&mut audit),
            Err(AuditError::InvalidChain)
        ));
        drop(audit);
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn reopened_unmatched_dispatch_intent_does_not_restore_spendable_credit() {
        let root =
            std::env::temp_dir().join(format!("northstar-task14-intent-{}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        fs::DirBuilder::new()
            .mode(0o700)
            .create(root.join("anchor"))
            .unwrap();
        fs::DirBuilder::new()
            .mode(0o700)
            .create(root.join("journal"))
            .unwrap();
        let path = root.join("journal/log");
        let anchor = || HostAnchor::lock(root.join("anchor")).unwrap();
        let mut audit = ReceiptAudit::create(&path, anchor()).unwrap();
        let one = NonZeroU64::new(1).unwrap();
        let process = ProcessId(one);
        let session = [4; 32];
        let limit = Budget {
            cpu: Duration::from_millis(30),
            memory_bytes: 0,
            tool_calls: 0,
        };
        let grant = LedgerEvent::Policy(BudgetEvent::Set {
            process,
            actor: BudgetActor {
                issuer: IssuerId(one),
                controller: ControllerId(one),
                grant: GrantId(one),
            },
            loosen: None,
            previous: None,
            next: limit,
        });
        commit(
            &mut audit,
            session,
            &[
                grant,
                LedgerEvent::Place(process, 0),
                LedgerEvent::Steal(process, 0, 1),
                LedgerEvent::Migrate(process, 0, 1),
                LedgerEvent::Begin(process, 1, 1),
            ],
        )
        .unwrap();
        drop(audit);
        let mut audit = ReceiptAudit::open(path, anchor()).unwrap();
        let snapshot = restore_budgets(&mut audit).unwrap();
        let b = snapshot.get(BudgetKey { session, process }).unwrap();
        assert_eq!(b.last_cpu, Some(1));
        assert_eq!(b.turns, 0);
        assert_eq!(b.status.cpu_left(), Duration::ZERO);
        assert!(b.unresolved_dispatch && !snapshot.is_sealed(session));
        drop(audit);
        fs::remove_dir_all(root).unwrap();
    }
}
