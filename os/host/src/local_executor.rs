//! Typed local work; trusted I/O and accounting stay on the executor side.
use std::{
    cell::RefCell,
    collections::HashMap,
    fs::{File, OpenOptions},
    io::{self, Write},
    num::NonZeroU64,
    os::unix::fs::OpenOptionsExt,
    path::Path,
    rc::Rc,
};

use hmac::{Hmac, Mac};
use northstar_os_core::{
    process::ProcessId,
    process_table::{
        EffectLedgerReceiptId, ExitReceiptId, ProcessTable, StopEvidence, StopRequest, StopTicket,
    },
};
use northstar_os_scheduler::{Dispatch, Scheduler, TaskExit};
use sha2::{Digest, Sha256};

use crate::{
    audit_chain::{random, AuditError, AuditHead, Hash, ReceiptAudit},
    BridgeReport, StopBridge, StopError, StopHost, Timeouts,
};
type Auth = Hmac<Sha256>;

/// Data-only job instructions. No arbitrary closures or receipt/ledger writes.
#[derive(Debug)]
pub enum Work {
    Append(Vec<u8>),
    Yield,
    Block,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExitReason {
    Completed,
    CooperativeCancellation,
    EffectWriteFailed,
    Panicked,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Effect {
    pub offset: u64,
    pub bytes: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExitReceipt {
    pub issuer: Hash,
    pub process: ProcessId,
    pub ticket: StopTicket,
    pub id: ExitReceiptId,
    pub status: TaskExit,
    pub reason: ExitReason,
    pub authentication: Hash,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EffectsReceipt {
    pub issuer: Hash,
    pub process: ProcessId,
    pub ticket: StopTicket,
    pub id: EffectLedgerReceiptId,
    pub effects: Vec<Effect>,
    pub authentication: Hash,
}

/// A transport may omit or modify these values; the host trusts neither the
/// transport nor the receipt shape. Both signed records must verify.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReceiptDelivery {
    pub report: BridgeReport,
    pub exit: Option<ExitReceipt>,
    pub effects: Option<EffectsReceipt>,
}

#[derive(Debug)]
pub enum BridgeError {
    Audit(AuditError),
    Io(io::Error),
    AlreadyBound,
    NotOurRequest,
    NotExited,
    ReceiptIdExhausted,
}
impl From<AuditError> for BridgeError {
    fn from(error: AuditError) -> Self {
        Self::Audit(error)
    }
}
impl From<io::Error> for BridgeError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

fn prefix(
    kind: u8,
    issuer: Hash,
    process: ProcessId,
    ticket: StopTicket,
    sequence: NonZeroU64,
) -> Vec<u8> {
    let mut out = b"Northstar local executor receipt v1\0".to_vec();
    out.push(kind);
    out.extend(issuer);
    out.extend(process.0.get().to_be_bytes());
    out.extend(ticket.process_id().0.get().to_be_bytes());
    out.extend(sequence.get().to_be_bytes());
    out
}

impl ExitReceipt {
    fn body(&self) -> Vec<u8> {
        let mut out = prefix(1, self.issuer, self.process, self.ticket, self.id.0);
        out.push(match self.status {
            TaskExit::Returned => 1,
            TaskExit::Cancelled => 2,
            TaskExit::Panicked => 3,
        });
        out.push(match self.reason {
            ExitReason::Completed => 1,
            ExitReason::CooperativeCancellation => 2,
            ExitReason::EffectWriteFailed => 3,
            ExitReason::Panicked => 4,
        });
        out
    }
}

impl EffectsReceipt {
    fn body(&self) -> Vec<u8> {
        let mut out = prefix(2, self.issuer, self.process, self.ticket, self.id.0);
        out.extend((self.effects.len() as u64).to_be_bytes());
        for effect in &self.effects {
            out.extend(effect.offset.to_be_bytes());
            out.extend((effect.bytes.len() as u64).to_be_bytes());
            out.extend(&effect.bytes);
        }
        out
    }
}

fn mac(key: &Hash, body: &[u8]) -> Auth {
    let mut auth = Auth::new_from_slice(key).expect("HMAC supports a 32-byte key");
    auth.update(body);
    auth
}

struct Sink {
    file: File,
    offset: u64,
}

#[derive(Default)]
struct Run {
    effects: Vec<Effect>,
    write_failed: bool,
    terminal: Option<TaskExit>,
    request: Option<StopRequest>,
    issued: Option<ReceiptDelivery>,
}

pub(crate) struct LocalRecords {
    key: Hash,
    issuer: Hash,
    sink: RefCell<Sink>,
    runs: RefCell<HashMap<ProcessId, Rc<RefCell<Run>>>>,
}

impl LocalRecords {
    pub(crate) fn new(effect_path: impl AsRef<Path>) -> Result<Rc<Self>, BridgeError> {
        let effect_path = effect_path.as_ref();
        let key = random()?;
        let issuer: Hash = Sha256::digest(key).into();
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(effect_path)?;
        let parent = effect_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        File::open(parent)?.sync_all()?;
        Ok(Rc::new(Self {
            key,
            issuer,
            sink: RefCell::new(Sink { file, offset: 0 }),
            runs: RefCell::new(HashMap::new()),
        }))
    }

    pub(crate) fn attach(
        self: &Rc<Self>,
        scheduler: &mut Scheduler,
        table: &ProcessTable,
        process: ProcessId,
        program: Vec<Work>,
    ) -> Result<(), StopError> {
        let run = Rc::new(RefCell::new(Run::default()));
        let task_run = Rc::clone(&run);
        let records = Rc::clone(self);
        scheduler.attach(table, process, move |task| {
            for op in program {
                match op {
                    Work::Yield => task.yield_now(),
                    Work::Block => task.block(),
                    Work::Append(bytes) => {
                        if !records.append(&mut task_run.borrow_mut(), &bytes) {
                            return;
                        }
                    }
                }
            }
        })?;
        self.runs.borrow_mut().insert(process, run);
        Ok(())
    }

    fn append(&self, run: &mut Run, bytes: &[u8]) -> bool {
        let mut remaining = bytes;
        while !remaining.is_empty() {
            let mut sink = self.sink.borrow_mut();
            if sink.offset.checked_add(remaining.len() as u64).is_none() {
                run.write_failed = true;
                return false;
            }
            match sink.file.write(remaining) {
                Ok(0) => {
                    run.write_failed = true;
                    return false;
                }
                Ok(n) => {
                    run.effects.push(Effect {
                        offset: sink.offset,
                        bytes: remaining[..n].to_vec(),
                    });
                    sink.offset += n as u64;
                    remaining = &remaining[n..];
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(_) => {
                    run.write_failed = true;
                    return false;
                }
            }
        }
        true
    }

    pub(crate) fn collect_exit<E>(
        &self,
        id: ProcessId,
        status: TaskExit,
        plan: Vec<Vec<u8>>,
        mut before_effect: impl FnMut() -> Result<(), E>,
    ) -> Result<(), E> {
        let mut run = Run {
            terminal: Some(status),
            ..Run::default()
        };
        if status == TaskExit::Returned {
            for effect in plan {
                before_effect()?;
                if !self.append(&mut run, &effect) {
                    break;
                }
            }
        }
        assert!(self
            .runs
            .borrow_mut()
            .insert(id, Rc::new(RefCell::new(run)))
            .is_none());
        Ok(())
    }

    fn run(&self, process: ProcessId) -> Option<Rc<RefCell<Run>>> {
        self.runs.borrow().get(&process).cloned()
    }

    pub(crate) fn observe(&self, dispatch: Dispatch) {
        if let Dispatch::Exited(process, status) = dispatch {
            if let Some(run) = self.run(process) {
                run.borrow_mut().terminal = Some(status);
            }
        }
    }

    pub(crate) fn exited(&self, process: ProcessId) -> bool {
        self.run(process)
            .is_some_and(|run| run.borrow().terminal.is_some())
    }

    pub(crate) fn authorize_issuance(&self, request: StopRequest) -> Result<(), StopError> {
        let run = self
            .run(request.ticket.process_id())
            .ok_or(StopError::UnexpectedLifecycle)?;
        run.borrow_mut().request = Some(request);
        Ok(())
    }

    pub(crate) fn verifies(&self, delivery: &ReceiptDelivery, request: &StopRequest) -> bool {
        let report = delivery.report;
        let (Some(exit), Some(effects)) = (&delivery.exit, &delivery.effects) else {
            return false;
        };
        let ticket = request.ticket;
        let process = ticket.process_id();
        exit.issuer == self.issuer && effects.issuer == self.issuer
            && report.ticket == ticket && exit.ticket == ticket && effects.ticket == ticket
            && exit.process == process && effects.process == process
            && report.evidence.exit == Some(exit.id) && report.evidence.effects_accounted == Some(effects.id)
            && mac(&self.key, &exit.body()).verify_slice(&exit.authentication).is_ok()
            && mac(&self.key, &effects.body()).verify_slice(&effects.authentication).is_ok()
            // No statement, even MAC-valid, can be consumed before this exact
            // pair has been durably anchored by the expected live executor.
            && self.run(process).is_some_and(|run| {
                let run = run.borrow();
                run.request == Some(*request) && run.issued.as_ref() == Some(delivery)
            })
    }
}

pub struct LocalExecutor {
    records: Rc<LocalRecords>,
    audit: ReceiptAudit,
    bound: bool,
}

impl LocalExecutor {
    /// A fresh, exclusively owned side-effect sink. Neither jobs nor the bridge
    /// transport choose the filesystem path or access its file handle.
    pub fn new(audit: ReceiptAudit, effect_path: impl AsRef<Path>) -> Result<Self, BridgeError> {
        Ok(Self {
            records: LocalRecords::new(effect_path)?,
            audit,
            bound: false,
        })
    }

    pub fn bind(
        &mut self,
        table: ProcessTable,
        timeouts: Timeouts,
    ) -> Result<StopHost, BridgeError> {
        if self.bound {
            return Err(BridgeError::AlreadyBound);
        }
        self.bound = true;
        let mut host = StopHost::new(table, Scheduler::new(|| {}), timeouts);
        host.local = Some(Rc::clone(&self.records));
        Ok(host)
    }

    pub fn head(&self) -> AuditHead {
        self.audit.head()
    }
}

impl StopBridge for LocalExecutor {
    fn poll(&mut self, request: &StopRequest) -> Result<Option<ReceiptDelivery>, BridgeError> {
        self.records.issue(&mut self.audit, request)
    }
}

impl LocalRecords {
    pub(crate) fn individual_effects(
        &self,
        audit: &mut ReceiptAudit,
        delivery: &ReceiptDelivery,
    ) -> Result<Vec<EffectsReceipt>, BridgeError> {
        let original = delivery
            .effects
            .as_ref()
            .ok_or(BridgeError::NotOurRequest)?;
        let mut receipts = Vec::new();
        let mut entries = Vec::new();
        for (i, effect) in original.effects.iter().enumerate() {
            let sequence = audit
                .head()
                .entries
                .checked_add(i as u64 + 1)
                .and_then(NonZeroU64::new)
                .ok_or(BridgeError::ReceiptIdExhausted)?;
            let mut receipt = EffectsReceipt {
                issuer: original.issuer,
                process: original.process,
                ticket: original.ticket,
                id: EffectLedgerReceiptId(sequence),
                effects: vec![effect.clone()],
                authentication: [0; 32],
            };
            let mut body = receipt.body();
            receipt.authentication = mac(&self.key, &body).finalize().into_bytes().into();
            body.extend(receipt.authentication);
            entries.push(body);
            receipts.push(receipt);
        }
        if !entries.is_empty() {
            audit.commit(&entries.iter().map(Vec::as_slice).collect::<Vec<_>>())?;
        }
        Ok(receipts)
    }

    pub(crate) fn issue(
        &self,
        audit: &mut ReceiptAudit,
        request: &StopRequest,
    ) -> Result<Option<ReceiptDelivery>, BridgeError> {
        let ticket = request.ticket;
        let process = ticket.process_id();
        let run = self.run(process).ok_or(BridgeError::NotOurRequest)?;
        let mut run = run.borrow_mut();
        if run.request != Some(*request) {
            return Err(BridgeError::NotOurRequest);
        }
        if let Some(pair) = &run.issued {
            audit.verify()?;
            return Ok(Some(pair.clone()));
        }
        let status = run.terminal.ok_or(BridgeError::NotExited)?;
        let reason = match status {
            TaskExit::Returned if run.write_failed => ExitReason::EffectWriteFailed,
            TaskExit::Returned => ExitReason::Completed,
            TaskExit::Cancelled => ExitReason::CooperativeCancellation,
            TaskExit::Panicked => ExitReason::Panicked,
        };
        let sequence = |offset| {
            audit
                .head()
                .entries
                .checked_add(offset)
                .and_then(NonZeroU64::new)
                .ok_or(BridgeError::ReceiptIdExhausted)
        };
        let mut exit = ExitReceipt {
            issuer: self.issuer,
            process,
            ticket,
            id: ExitReceiptId(sequence(1)?),
            status,
            reason,
            authentication: [0; 32],
        };
        let mut effects = EffectsReceipt {
            issuer: self.issuer,
            process,
            ticket,
            id: EffectLedgerReceiptId(sequence(2)?),
            effects: run.effects.clone(),
            authentication: [0; 32],
        };
        let mut exit_entry = exit.body();
        let mut effects_entry = effects.body();
        exit.authentication = mac(&self.key, &exit_entry).finalize().into_bytes().into();
        effects.authentication = mac(&self.key, &effects_entry)
            .finalize()
            .into_bytes()
            .into();
        exit_entry.extend(exit.authentication);
        effects_entry.extend(effects.authentication);
        self.sink.borrow().file.sync_all()?;
        audit.issue_pair(&exit_entry, &effects_entry)?;
        let pair = ReceiptDelivery {
            report: BridgeReport {
                ticket,
                evidence: StopEvidence {
                    exit: Some(exit.id),
                    effects_accounted: Some(effects.id),
                },
            },
            exit: Some(exit),
            effects: Some(effects),
        };
        run.issued = Some(pair.clone());
        Ok(Some(pair))
    }
}
