//! Canonical, typed records in the task-6 independently anchored journal.
use crate::audit_chain::{AuditError, Hash, ReceiptAudit};
use northstar_os_core::{
    budget::{Budget, BudgetActor, BudgetEvent},
    permissions::{GrantId, IssuerId},
    process::ProcessId,
    process_table::ControllerId,
};
use std::{num::NonZeroU64, time::Duration};

const PREFIX: &[u8] = b"Northstar budget v1\0";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BudgetRecord {
    pub session: Hash,
    pub event: BudgetEvent,
}

pub(crate) fn encode(record: BudgetRecord) -> Vec<u8> {
    fn budget(out: &mut Vec<u8>, limit: Budget) {
        out.extend(limit.cpu.as_nanos().to_be_bytes());
        out.extend(limit.memory_bytes.to_be_bytes());
        out.extend(limit.tool_calls.to_be_bytes());
    }
    let mut out = PREFIX.to_vec();
    out.extend(record.session);
    match record.event {
        BudgetEvent::Set {
            process,
            actor,
            loosen,
            previous,
            next,
        } => {
            out.push(1);
            for n in [
                process.0.get(),
                actor.issuer.0.get(),
                actor.controller.0.get(),
                actor.grant.0.get(),
                loosen.map_or(0, |id| id.0.get()),
            ] {
                out.extend(n.to_be_bytes());
            }
            out.push(u8::from(previous.is_some()));
            if let Some(old) = previous {
                budget(&mut out, old);
            }
            budget(&mut out, next);
        }
        BudgetEvent::ToolDenied {
            process,
            limit,
            used,
        } => {
            out.push(2);
            out.extend(process.0.get().to_be_bytes());
            out.extend(limit.to_be_bytes());
            out.extend(used.to_be_bytes());
        }
        BudgetEvent::CpuSuspended {
            process,
            limit,
            used,
        } => {
            out.push(3);
            out.extend(process.0.get().to_be_bytes());
            out.extend(limit.as_nanos().to_be_bytes());
            out.extend(used.as_nanos().to_be_bytes());
        }
    }
    out
}

pub(crate) fn decode(mut bytes: &[u8]) -> Option<BudgetRecord> {
    fn number(bytes: &mut &[u8]) -> Option<u64> {
        Some(u64::from_be_bytes(take(bytes)?))
    }
    fn nz(bytes: &mut &[u8]) -> Option<NonZeroU64> {
        NonZeroU64::new(number(bytes)?)
    }
    fn take<const N: usize>(bytes: &mut &[u8]) -> Option<[u8; N]> {
        let (first, rest) = bytes.split_at_checked(N)?;
        *bytes = rest;
        first.try_into().ok()
    }
    fn cpu(bytes: &mut &[u8]) -> Option<Duration> {
        let nanos = u128::from_be_bytes(take(bytes)?);
        Some(Duration::new(
            u64::try_from(nanos / 1_000_000_000).ok()?,
            (nanos % 1_000_000_000) as u32,
        ))
    }
    fn budget(bytes: &mut &[u8]) -> Option<Budget> {
        Some(Budget {
            cpu: cpu(bytes)?,
            memory_bytes: number(bytes)?,
            tool_calls: number(bytes)?,
        })
    }
    bytes = bytes.strip_prefix(PREFIX)?;
    let session = take(&mut bytes)?;
    let [tag] = take(&mut bytes)?;
    let process = ProcessId(nz(&mut bytes)?);
    let event = match tag {
        1 => {
            let actor = BudgetActor {
                issuer: IssuerId(nz(&mut bytes)?),
                controller: ControllerId(nz(&mut bytes)?),
                grant: GrantId(nz(&mut bytes)?),
            };
            let loosen = NonZeroU64::new(number(&mut bytes)?).map(GrantId);
            let previous = match take(&mut bytes)? {
                [0] => None,
                [1] => Some(budget(&mut bytes)?),
                _ => return None,
            };
            BudgetEvent::Set {
                process,
                actor,
                loosen,
                previous,
                next: budget(&mut bytes)?,
            }
        }
        2 => BudgetEvent::ToolDenied {
            process,
            limit: number(&mut bytes)?,
            used: number(&mut bytes)?,
        },
        3 => BudgetEvent::CpuSuspended {
            process,
            limit: cpu(&mut bytes)?,
            used: cpu(&mut bytes)?,
        },
        _ => return None,
    };
    bytes.is_empty().then_some(BudgetRecord { session, event })
}

pub(crate) fn write(
    audit: &mut ReceiptAudit,
    session: Hash,
    event: BudgetEvent,
) -> Result<(), AuditError> {
    let entry = encode(BudgetRecord { session, event });
    audit.commit(&[&entry])?;
    Ok(())
}

pub fn read_budget_records(audit: &mut ReceiptAudit) -> Result<Vec<BudgetRecord>, AuditError> {
    let mut records = Vec::new();
    let mut malformed = false;
    audit.verified_small_records(|bytes| {
        if bytes.starts_with(PREFIX) {
            if let Some(record) = decode(bytes) {
                records.push(record);
            } else {
                malformed = true;
            }
        }
    })?;
    if malformed {
        return Err(AuditError::InvalidChain);
    }
    Ok(records)
}
