//! Governed multi-CPU controller. Workers cannot bypass the journal or issue receipts.
use crate::{
    audit_chain::{random, AuditError, AuditHead, Hash, ReceiptAudit},
    local_executor::LocalRecords,
    multi_ledger::{self as ledger, LedgerEvent},
    BridgeError, EffectsReceipt, ReceiptDelivery, StopError,
};
use northstar_os_core::{
    budget::{
        Budget, BudgetAuthority, BudgetCommitError, BudgetEvent, BudgetIssuer, BudgetStatus,
        LoosenBudget,
    },
    permissions::IssuerId,
    process::{IsolationDomainId, Priority, ProcessId, ProcessState},
    process_table::{
        ControlCommand, ControlOutcome, LifecycleAuthority, LifecycleCapability, LifecycleScope,
        ProcessTable, StopConfirmed, TableError,
    },
    resources::ResourceLimits,
};
use northstar_os_scheduler::{
    multi::{self, AccountedStepError, CpuStep, CpuWake, MeterEvent, MultiError, MultiScheduler},
    ComputeProbe, Dispatch, NativeOp,
};
use std::{
    collections::BTreeMap,
    io,
    path::Path,
    rc::Rc,
    sync::{mpsc, Arc, Mutex, MutexGuard},
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

const MAX_EFFECT_BYTES: usize = 64 * 1024;
const MAX_SLICE: Duration = Duration::from_millis(100);
type Audit = Arc<Mutex<ReceiptAudit>>;
fn locked(audit: &Audit) -> MutexGuard<'_, ReceiptAudit> {
    audit.lock().expect("audit owner poisoned")
}

#[derive(Debug)]
pub enum MultiHostError {
    Audit(AuditError),
    Scheduler(MultiError),
    Budget(BudgetCommitError<AuditError>),
    Lifecycle(TableError),
    Executor(BridgeError),
    Stop(StopError),
    Io(io::Error),
    InvalidPlan,
    UnknownProcess,
    NotReady,
    Failed,
    Sealed,
    WorkerLost,
    Incomplete(Vec<ProcessId>),
    ReceiptMismatch,
}
impl std::fmt::Display for MultiHostError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "multi-CPU host: {self:?}")
    }
}
impl std::error::Error for MultiHostError {}
macro_rules! from_error {
    ($ty:ty, $variant:ident) => {
        impl From<$ty> for MultiHostError {
            fn from(e: $ty) -> Self {
                Self::$variant(e)
            }
        }
    };
}
from_error!(AuditError, Audit);
from_error!(MultiError, Scheduler);
from_error!(BudgetCommitError<AuditError>, Budget);
from_error!(TableError, Lifecycle);
from_error!(BridgeError, Executor);
from_error!(StopError, Stop);
from_error!(io::Error, Io);

pub struct NativeJob {
    pub pin: bool,
    pub slice: Duration,
    pub program: Vec<NativeOp>,
    pub probe: ComputeProbe,
    /// Trusted, explicit append plan, not a guest-supplied receipt or path.
    /// Attempts consume tool budget; executed only after observed normal exit.
    pub effects: Vec<Vec<u8>>,
}
struct Staged {
    cpu: usize,
    run: Option<NativeJob>,
}
pub struct MultiHostBuilder {
    audit: ReceiptAudit,
    records: Rc<LocalRecords>,
    session: Hash,
    table: ProcessTable,
    cpus: Vec<usize>,
    staged: BTreeMap<ProcessId, Staged>,
    failed: bool,
}
impl MultiHostBuilder {
    pub fn new(
        issuer: IssuerId,
        audit: ReceiptAudit,
        effects_path: impl AsRef<Path>,
        cpus: Vec<usize>,
    ) -> Result<(Self, LifecycleAuthority, BudgetIssuer), MultiHostError> {
        let allowed = multi::available_cpus()?;
        if cpus.is_empty()
            || cpus
                .iter()
                .enumerate()
                .any(|(i, c)| !allowed.contains(c) || cpus[..i].contains(c))
        {
            return Err(MultiHostError::InvalidPlan);
        }
        let (table, life, budget) = ProcessTable::new_governed(issuer, Duration::from_secs(10));
        let records = LocalRecords::new(effects_path)?;
        Ok((
            Self {
                audit,
                records,
                session: random()?,
                table,
                cpus,
                staged: BTreeMap::new(),
                failed: false,
            },
            life,
            budget,
        ))
    }
    #[allow(clippy::too_many_arguments)]
    pub fn grant(
        &mut self,
        cpu: usize,
        spawn: &LifecycleCapability,
        budget_cap: &BudgetAuthority,
        domain: IsolationDomainId,
        limits: ResourceLimits,
        budget: Budget,
        priority: Priority,
    ) -> Result<ProcessId, MultiHostError> {
        self.admit_budget(
            cpu, spawn, budget_cap, domain, limits, budget, priority, None,
        )
    }
    /// Explicitly re-admit a recovered budget under fresh exact-scope proofs.
    /// The historical key is consumed once in the same verified journal.
    #[allow(clippy::too_many_arguments)]
    pub fn restore_job_budget(
        &mut self,
        cpu: usize,
        spawn: &LifecycleCapability,
        budget_cap: &BudgetAuthority,
        domain: IsolationDomainId,
        limits: ResourceLimits,
        prior: ledger::BudgetKey,
        priority: Priority,
    ) -> Result<ProcessId, MultiHostError> {
        if self.failed {
            return Err(MultiHostError::Failed);
        }
        if prior.session == self.session {
            return Err(MultiHostError::InvalidPlan);
        }
        let recovered = ledger::restore_budgets(&mut self.audit)?
            .available(prior)
            .ok_or(MultiHostError::UnknownProcess)?;
        self.admit_budget(
            cpu,
            spawn,
            budget_cap,
            domain,
            limits,
            recovered.status.limit,
            priority,
            Some((prior, recovered.status)),
        )
    }
    #[allow(clippy::too_many_arguments)]
    fn admit_budget(
        &mut self,
        cpu: usize,
        spawn: &LifecycleCapability,
        budget_cap: &BudgetAuthority,
        domain: IsolationDomainId,
        limits: ResourceLimits,
        budget: Budget,
        priority: Priority,
        inherited: Option<(ledger::BudgetKey, BudgetStatus)>,
    ) -> Result<ProcessId, MultiHostError> {
        if self.failed {
            return Err(MultiHostError::Failed);
        }
        if !self.cpus.contains(&cpu) {
            return Err(MultiHostError::InvalidPlan);
        }
        let result = self.table.spawn_budgeted_with_debt(
            Some(spawn),
            domain,
            limits,
            Some(budget_cap),
            budget,
            priority,
            inherited.map_or(Duration::ZERO, |(_, b)| b.cpu_used),
            inherited.map_or(0, |(_, b)| b.tools_used),
            |event| {
                let BudgetEvent::Set { process, .. } = event else {
                    unreachable!()
                };
                let mut events = vec![LedgerEvent::Policy(event), LedgerEvent::Place(process, cpu)];
                if let Some((prior, _)) = inherited {
                    events.push(LedgerEvent::Inherit(process, prior));
                }
                ledger::commit(&mut self.audit, self.session, &events)
            },
        );
        let id = self.budget_result(result)?.lifecycle.transition.process.id;
        self.staged.insert(id, Staged { cpu, run: None });
        Ok(id)
    }
    fn budget_result<T>(
        &mut self,
        result: Result<T, BudgetCommitError<AuditError>>,
    ) -> Result<T, MultiHostError> {
        if matches!(result, Err(BudgetCommitError::Journal(_))) {
            self.failed = true;
        }
        Ok(result?)
    }
    pub fn change_budget(
        &mut self,
        id: ProcessId,
        budget: Budget,
        proof: &BudgetAuthority,
        loosen: Option<&LoosenBudget>,
    ) -> Result<BudgetStatus, MultiHostError> {
        if self.failed {
            return Err(MultiHostError::Failed);
        }
        let staged = self.staged.get(&id).ok_or(MultiHostError::UnknownProcess)?;
        let old = self
            .table
            .budget(id)
            .ok_or(MultiHostError::UnknownProcess)?;
        if staged.run.as_ref().is_some_and(|job| {
            job.effects.len() as u64 > budget.tool_calls.saturating_sub(old.tools_used)
        }) {
            return Err(MultiHostError::InvalidPlan);
        }
        let result = self
            .table
            .change_budget(id, budget, Some(proof), loosen, |e| {
                ledger::commit(&mut self.audit, self.session, &[LedgerEvent::Policy(e)])
            });
        self.budget_result(result)
    }
    pub fn prepare(
        &mut self,
        id: ProcessId,
        run: &LifecycleCapability,
        job: NativeJob,
    ) -> Result<(), MultiHostError> {
        if self.failed {
            return Err(MultiHostError::Failed);
        }
        let staged = self
            .staged
            .get_mut(&id)
            .ok_or(MultiHostError::UnknownProcess)?;
        let budget = self
            .table
            .budget(id)
            .ok_or(MultiHostError::UnknownProcess)?;
        let bytes = job.effects.iter().try_fold(0usize, |n, e| {
            if e.is_empty() {
                None
            } else {
                n.checked_add(e.len())
            }
        });
        if staged.run.is_some()
            || job.program.is_empty()
            || job.slice.is_zero()
            || job.slice > MAX_SLICE
            || job.effects.len() as u64 > budget.limit.tool_calls.saturating_sub(budget.tools_used)
            || bytes.is_none_or(|n| n > MAX_EFFECT_BYTES)
        {
            return Err(MultiHostError::InvalidPlan);
        }
        self.table
            .control(Some(run), id, ControlCommand::Run, Instant::now())?;
        staged.run = Some(job);
        Ok(())
    }
    pub fn start(self) -> Result<MultiHost, MultiHostError> {
        if self.failed {
            return Err(MultiHostError::Failed);
        }
        if self.staged.values().any(|s| s.run.is_none()) {
            return Err(MultiHostError::NotReady);
        }
        let scheduler = MultiScheduler::new(self.table, self.cpus.clone())?;
        let audit = Arc::new(Mutex::new(self.audit));
        let mut host = MultiHost {
            scheduler,
            session: self.session,
            records: self.records,
            audit,
            workers: Vec::new(),
            tasks: BTreeMap::new(),
            failed: false,
            sealed: false,
        };
        for (id, staged) in self.staged {
            let run = staged.run.expect("checked");
            let wake = host.scheduler.attach_native(
                staged.cpu,
                id,
                run.pin,
                run.slice,
                run.program,
                run.probe,
            )?;
            host.tasks.insert(
                id,
                JobState {
                    wake,
                    plan: Some(run.effects),
                    exited: false,
                },
            );
        }
        for cpu in self.cpus {
            host.workers.push(Worker::start(
                host.scheduler.clone(),
                Arc::clone(&host.audit),
                self.session,
                cpu,
            )?);
        }
        Ok(host)
    }
}

enum Command {
    Step,
    Quit,
}
struct Worker {
    cpu: usize,
    tx: mpsc::Sender<Command>,
    rx: mpsc::Receiver<Result<CpuStep, AccountedStepError<AuditError>>>,
    join: Option<JoinHandle<()>>,
}
impl Worker {
    fn start(
        scheduler: MultiScheduler,
        audit: Audit,
        session: Hash,
        cpu: usize,
    ) -> Result<Self, MultiHostError> {
        let (tx, orders) = mpsc::channel();
        let (outputs, rx) = mpsc::channel();
        let (bound, ready) = mpsc::sync_channel(0);
        let join = thread::Builder::new()
            .name(format!("northstar-cpu-{cpu}"))
            .spawn(move || {
                let mut driver = match scheduler.bind(cpu) {
                    Ok(d) => {
                        if bound.send(Ok(())).is_err() {
                            return;
                        }
                        d
                    }
                    Err(e) => {
                        let _ = bound.send(Err(e));
                        return;
                    }
                };
                while let Ok(Command::Step) = orders.recv() {
                    let out = driver.step_accounted(|event| {
                        let mut a = locked(&audit);
                        match event {
                            MeterEvent::Handoff { process, from, to } => ledger::commit(
                                &mut a,
                                session,
                                &[
                                    LedgerEvent::Steal(process, from, to),
                                    LedgerEvent::Migrate(process, from, to),
                                ],
                            ),
                            MeterEvent::Begin { process, cpu, turn } => ledger::commit(
                                &mut a,
                                session,
                                &[LedgerEvent::Begin(process, cpu, turn)],
                            ),
                            event => ledger::commit(&mut a, session, &[LedgerEvent::Charge(event)]),
                        }
                    });
                    let failed = out.is_err();
                    if outputs.send(out).is_err() || failed {
                        break;
                    }
                }
            })?;
        let worker = Self {
            cpu,
            tx,
            rx,
            join: Some(join),
        };
        ready.recv().map_err(|_| MultiHostError::WorkerLost)??;
        Ok(worker)
    }
}
impl Drop for Worker {
    fn drop(&mut self) {
        let _ = self.tx.send(Command::Quit);
        if let Some(join) = self.join.take() {
            let _ = join.join();
        }
    }
}

struct JobState {
    wake: CpuWake,
    plan: Option<Vec<Vec<u8>>>,
    exited: bool,
}
pub struct MultiHost {
    scheduler: MultiScheduler,
    audit: Audit,
    records: Rc<LocalRecords>,
    session: Hash,
    workers: Vec<Worker>,
    tasks: BTreeMap<ProcessId, JobState>,
    failed: bool,
    sealed: bool,
}
/// Task-6 signed effect record, individual or aggregate as indicated by its body.
pub type EffectLedgerReceipt = EffectsReceipt;

/// Separate exact-scope proofs: no rights inferred from collected receipts.
pub struct ShutdownProof<'a> {
    pub kill: &'a LifecycleCapability,
    pub confirm: &'a LifecycleCapability,
}
#[derive(Debug)]
pub struct ShutdownConfirmation {
    pub session: Hash,
    pub sealed_head: AuditHead,
    pub task_receipts: Vec<ReceiptDelivery>,
    pub effect_receipts: Vec<EffectLedgerReceipt>,
    pub confirmed: Vec<StopConfirmed>,
}
impl MultiHost {
    pub fn session(&self) -> Hash {
        self.session
    }
    pub fn status(&self, id: ProcessId) -> Option<(ProcessState, Option<BudgetStatus>)> {
        self.scheduler.status(id)
    }
    pub fn audit_head(&self) -> AuditHead {
        locked(&self.audit).head()
    }
    fn available(&self) -> Result<(), MultiHostError> {
        if self.failed {
            Err(MultiHostError::Failed)
        } else if self.sealed {
            Err(MultiHostError::Sealed)
        } else {
            Ok(())
        }
    }
    /// Target-bound readiness can be handed to an event producer, including
    /// while this controller is blocking on a round. It grants no control rights.
    pub fn readiness(&self, id: ProcessId) -> Result<CpuWake, MultiHostError> {
        self.available()?;
        Ok(self
            .tasks
            .get(&id)
            .ok_or(MultiHostError::UnknownProcess)?
            .wake
            .clone())
    }
    pub fn notify(&self, id: ProcessId) -> Result<bool, MultiHostError> {
        self.available()?;
        Ok(self
            .tasks
            .get(&id)
            .ok_or(MultiHostError::UnknownProcess)?
            .wake
            .notify()?)
    }
    pub fn resume(&self, id: ProcessId, proof: &LifecycleCapability) -> Result<(), MultiHostError> {
        self.available()?;
        let task = self.tasks.get(&id).ok_or(MultiHostError::UnknownProcess)?;
        self.scheduler.control(
            &task.wake,
            Some(proof),
            ControlCommand::Resume,
            Instant::now(),
        )?;
        Ok(())
    }
    pub fn change_budget(
        &mut self,
        id: ProcessId,
        next: Budget,
        proof: &BudgetAuthority,
        loosen: Option<&LoosenBudget>,
    ) -> Result<BudgetStatus, MultiHostError> {
        self.available()?;
        let task = self.tasks.get(&id).ok_or(MultiHostError::UnknownProcess)?;
        let (_, old) = self.status(id).ok_or(MultiHostError::UnknownProcess)?;
        if task.plan.as_ref().is_some_and(|p| {
            p.len() as u64
                > next
                    .tool_calls
                    .saturating_sub(old.expect("governed").tools_used)
        }) {
            return Err(MultiHostError::InvalidPlan);
        }
        let result =
            self.scheduler
                .change_budget(&task.wake, next, Some(proof), loosen, |event| {
                    ledger::commit(
                        &mut locked(&self.audit),
                        self.session,
                        &[LedgerEvent::Policy(event)],
                    )
                })?;
        if matches!(result, Err(BudgetCommitError::Journal(_))) {
            self.failed = true;
        }
        Ok(result?)
    }
    pub fn drive_round(&mut self) -> Result<Vec<CpuStep>, MultiHostError> {
        self.available()?;
        let result = self.round();
        if result.is_err() {
            self.failed = true;
        }
        result
    }
    fn round(&mut self) -> Result<Vec<CpuStep>, MultiHostError> {
        let steps = Self::step_workers(self.workers.iter())?;
        self.observe(&steps)?;
        Ok(steps)
    }

    /// Drive one named worker for controlled placement or diagnostics.
    pub fn drive_cpu(&mut self, cpu: usize) -> Result<CpuStep, MultiHostError> {
        self.available()?;
        let worker = self
            .workers
            .iter()
            .find(|worker| worker.cpu == cpu)
            .ok_or(MultiHostError::InvalidPlan)?;
        let result = Self::step_workers(std::iter::once(worker)).and_then(|steps| {
            self.observe(&steps)?;
            Ok(steps[0])
        });
        if result.is_err() {
            self.failed = true;
        }
        result
    }
    fn step_workers<'a>(
        workers: impl Iterator<Item = &'a Worker>,
    ) -> Result<Vec<CpuStep>, MultiHostError> {
        let workers: Vec<_> = workers.collect();
        for worker in &workers {
            worker
                .tx
                .send(Command::Step)
                .map_err(|_| MultiHostError::WorkerLost)?;
        }
        // Join every dispatched step, even when a peer reports an error.
        let outcomes: Vec<_> = workers
            .into_iter()
            .map(|worker| {
                worker
                    .rx
                    .recv()
                    .map_err(|_| MultiHostError::WorkerLost)?
                    .map_err(|err| match err {
                        AccountedStepError::Driver(e) => MultiHostError::Scheduler(e),
                        AccountedStepError::Journal(e) => MultiHostError::Audit(e),
                    })
            })
            .collect();
        outcomes.into_iter().collect()
    }
    fn observe(&mut self, steps: &[CpuStep]) -> Result<(), MultiHostError> {
        for step in steps {
            if let Dispatch::Exited(id, status) = step.dispatch {
                let task = self
                    .tasks
                    .get_mut(&id)
                    .ok_or(MultiHostError::UnknownProcess)?;
                let plan = task.plan.take().ok_or(MultiHostError::ReceiptMismatch)?;
                self.records
                    .collect_exit(id, status, plan, || -> Result<(), MultiHostError> {
                        self.scheduler.reserve_effect(&task.wake, |event| {
                            let event = match event {
                                Ok(used) => LedgerEvent::Tool(id, used),
                                Err(denied) => LedgerEvent::Policy(denied),
                            };
                            ledger::commit(&mut locked(&self.audit), self.session, &[event])
                        })??;
                        Ok(())
                    })?;
                task.exited = true;
            }
        }
        Ok(())
    }

    /// Drives real workers. Incomplete drain is retryable, not confirmation:
    /// readiness and authorized budget changes can be provided between calls.
    pub fn shutdown(
        &mut self,
        proofs: &BTreeMap<ProcessId, ShutdownProof<'_>>,
        max_rounds: usize,
    ) -> Result<ShutdownConfirmation, MultiHostError> {
        self.available()?;
        for &id in self.tasks.keys() {
            let proof = proofs.get(&id).ok_or(MultiHostError::UnknownProcess)?;
            self.scheduler.authorize_lifecycle(
                Some(proof.kill),
                LifecycleScope::Control(id, ControlCommand::Kill),
            )?;
            self.scheduler
                .authorize_lifecycle(Some(proof.confirm), LifecycleScope::ConfirmStop(id))?;
        }
        for _ in 0..max_rounds {
            if self.tasks.values().all(|task| task.exited) {
                break;
            }
            let steps = self.drive_round()?;
            if steps.iter().all(|step| step.dispatch == Dispatch::Idle) {
                break;
            }
        }
        let pending: Vec<_> = self
            .tasks
            .iter()
            .filter_map(|(&id, t)| (!t.exited).then_some(id))
            .collect();
        if !pending.is_empty() {
            return Err(MultiHostError::Incomplete(pending));
        }
        let result = self.seal_and_confirm(proofs, || {});
        if result.is_err() {
            self.failed = true;
        }
        result
    }
    fn seal_and_confirm(
        &mut self,
        proofs: &BTreeMap<ProcessId, ShutdownProof<'_>>,
        before_seal: impl FnOnce(),
    ) -> Result<ShutdownConfirmation, MultiHostError> {
        let mut requests = Vec::new();
        let mut task_receipts = Vec::new();
        let mut effect_receipts = Vec::new();
        let mut audit = locked(&self.audit);
        for (&id, task) in &self.tasks {
            let ControlOutcome::StopRequested(request) = self.scheduler.control(
                &task.wake,
                Some(proofs[&id].kill),
                ControlCommand::Kill,
                Instant::now(),
            )?
            else {
                return Err(MultiHostError::ReceiptMismatch);
            };
            self.records.authorize_issuance(request)?;
            let pair = self
                .records
                .issue(&mut audit, &request)?
                .ok_or(MultiHostError::ReceiptMismatch)?;
            if !self.records.verifies(&pair, &request) {
                return Err(MultiHostError::ReceiptMismatch);
            }
            effect_receipts.extend(self.records.individual_effects(&mut audit, &pair)?);
            task_receipts.push(pair);
            requests.push((id, request));
        }
        before_seal();
        ledger::commit(
            &mut audit,
            self.session,
            &[LedgerEvent::Seal(self.tasks.len() as u64)],
        )?;
        let sealed_head = audit.verify()?;
        if !ledger::restore_budgets(&mut audit)?.is_sealed(self.session) {
            return Err(MultiHostError::ReceiptMismatch);
        }
        self.sealed = true;
        let mut confirmed = Vec::new();
        for ((id, request), receipt) in requests.into_iter().zip(&task_receipts) {
            confirmed.push(self.scheduler.confirm_drained(
                &self.tasks[&id].wake,
                Some(proofs[&id].confirm),
                request.ticket,
                receipt.report.evidence,
            )?);
        }
        drop(audit);
        self.workers.clear();
        Ok(ShutdownConfirmation {
            session: self.session,
            sealed_head,
            task_receipts,
            effect_receipts,
            confirmed,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{audit_chain::HostAnchor, multi_ledger::restore_budgets};
    use northstar_os_core::{
        budget::BudgetScope, permissions::GrantId, process_table::ControllerId,
    };
    use std::os::unix::fs::DirBuilderExt;
    use std::{fs, num::NonZeroU64};

    #[test]
    fn loss_of_anchor_at_final_seal_leaves_receipts_but_no_confirmation() {
        let nz = |n| NonZeroU64::new(n).unwrap();
        let root = std::env::temp_dir().join(format!(
            "northstar-task14-seal-fault-{}",
            std::process::id()
        ));
        fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        fs::DirBuilder::new()
            .mode(0o700)
            .create(root.join("anchor"))
            .unwrap();
        fs::DirBuilder::new()
            .mode(0o700)
            .create(root.join("journal"))
            .unwrap();
        let anchor = || HostAnchor::lock(root.join("anchor")).unwrap();
        let log = root.join("journal/log");
        let cpu = multi::available_cpus().unwrap()[0];
        let (mut builder, life, budget) = MultiHostBuilder::new(
            IssuerId(nz(7)),
            ReceiptAudit::create(&log, anchor()).unwrap(),
            root.join("effects"),
            vec![cpu],
        )
        .unwrap();
        let cap = |scope| life.grant(GrantId(nz(8)), ControllerId(nz(9)), scope);
        let domain = IsolationDomainId(nz(1));
        let id = builder
            .grant(
                cpu,
                &cap(LifecycleScope::Spawn(domain)),
                &budget.grant(
                    GrantId(nz(10)),
                    ControllerId(nz(9)),
                    BudgetScope::SetAtSpawn(domain),
                ),
                domain,
                ResourceLimits {
                    context_tokens: 0,
                    tool_calls: 0,
                    wall_time: Duration::ZERO,
                },
                Budget {
                    cpu: Duration::from_secs(1),
                    memory_bytes: 0,
                    tool_calls: 1,
                },
                Priority::Normal,
            )
            .unwrap();
        builder
            .prepare(
                id,
                &cap(LifecycleScope::Control(id, ControlCommand::Run)),
                NativeJob {
                    pin: true,
                    slice: Duration::from_millis(20),
                    program: vec![NativeOp::Compute(nz(100))],
                    probe: ComputeProbe::default(),
                    effects: vec![b"effect".to_vec()],
                },
            )
            .unwrap();
        let mut host = builder.start().unwrap();
        let session = host.session();
        host.drive_cpu(cpu).unwrap();
        let kill = cap(LifecycleScope::Control(id, ControlCommand::Kill));
        let confirm = cap(LifecycleScope::ConfirmStop(id));
        let proofs = BTreeMap::from([(
            id,
            ShutdownProof {
                kill: &kill,
                confirm: &confirm,
            },
        )]);
        let head_before_receipts = host.audit_head().entries;
        let result = host.seal_and_confirm(&proofs, || {
            fs::rename(root.join("anchor/head"), root.join("anchor/hold")).unwrap()
        });
        assert!(matches!(result, Err(MultiHostError::Audit(_))));
        assert!(!host.sealed);
        assert_eq!(host.status(id).unwrap().0, ProcessState::Stopping);
        assert_eq!(host.audit_head().entries, head_before_receipts + 3); // pair plus individual effect receipt
        drop(host);
        fs::rename(root.join("anchor/hold"), root.join("anchor/head")).unwrap();
        let mut audit = ReceiptAudit::open(log, anchor()).unwrap();
        assert!(!restore_budgets(&mut audit).unwrap().is_sealed(session));
        assert_eq!(fs::read(root.join("effects")).unwrap(), b"effect");
        drop(audit);
        fs::remove_dir_all(root).unwrap();
    }
}
