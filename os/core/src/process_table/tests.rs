use super::*;

const GRACE: Duration = Duration::from_secs(7);

fn nz(n: u64) -> NonZeroU64 {
    NonZeroU64::new(n).unwrap()
}

fn domain() -> IsolationDomainId {
    IsolationDomainId(nz(1))
}

fn limits() -> ResourceLimits {
    ResourceLimits {
        context_tokens: 128,
        tool_calls: 1,
        wall_time: Duration::from_secs(1),
    }
}

fn table(grace: Duration) -> (ProcessTable, LifecycleAuthority) {
    ProcessTable::new(IssuerId(nz(2)), grace)
}

fn grant(a: &LifecycleAuthority, scope: LifecycleScope) -> LifecycleCapability {
    let (id, controller) = match scope {
        LifecycleScope::Spawn(_) => (1, 1),
        LifecycleScope::Control(_, ControlCommand::Run) => (2, 2),
        LifecycleScope::Control(_, ControlCommand::Suspend) => (3, 2),
        LifecycleScope::Control(_, ControlCommand::Resume) => (4, 2),
        LifecycleScope::Control(_, ControlCommand::Kill) => (5, 2),
        LifecycleScope::CancelTask(_) => (9, 2),
        LifecycleScope::SetPriority(_) => (9, 4),
        LifecycleScope::ConfirmStop(_) => (6, 3),
        LifecycleScope::EscalateStop(_) => (7, 4),
        LifecycleScope::Reap(_) => (8, 4),
    };
    a.grant(GrantId(nz(id)), ControllerId(nz(controller)), scope)
}

fn spawn(t: &mut ProcessTable, a: &LifecycleAuthority) -> ProcessId {
    let cap = grant(a, LifecycleScope::Spawn(domain()));
    let registration = t.spawn(Some(&cap), domain(), limits()).unwrap();
    assert_eq!(registration.lifecycle.transition.to, ProcessState::Spawned);
    registration.lifecycle.transition.process.id
}

fn kill(t: &mut ProcessTable, a: &LifecycleAuthority, id: ProcessId, now: Instant) -> StopRequest {
    let cap = grant(a, LifecycleScope::Control(id, ControlCommand::Kill));
    let ControlOutcome::StopRequested(request) = t
        .control(Some(&cap), id, ControlCommand::Kill, now)
        .unwrap()
    else {
        panic!("kill must yield a request, not a completed stop");
    };
    request
}

fn evidence() -> StopEvidence {
    StopEvidence {
        exit: Some(ExitReceiptId(nz(9))),
        effects_accounted: Some(EffectLedgerReceiptId(nz(10))),
    }
}

#[test]
fn ids_increase_across_tables_and_are_not_reused_after_reap() {
    let (mut t, a) = table(GRACE);
    let old = spawn(&mut t, &a);
    assert!(t.get(old).is_some());
    let old_identity = t.get(old).unwrap().identity();
    let request = kill(&mut t, &a, old, Instant::now());
    let confirm = grant(&a, LifecycleScope::ConfirmStop(old));
    t.confirm_stop(Some(&confirm), request.ticket, evidence())
        .unwrap();
    let reap = grant(&a, LifecycleScope::Reap(old));
    assert_eq!(t.reap(Some(&reap), old).unwrap().process, old_identity);
    assert!(t.get(old).is_none());
    let next = spawn(&mut t, &a);
    assert!(next.0 > old.0);
    assert_eq!(
        t.confirm_stop(Some(&confirm), request.ticket, evidence()),
        Err(TableError::NotFound(old))
    );
    assert!(t.get(next).is_some());
    drop(t);
    let (mut new_table, a2) = table(GRACE);
    assert!(spawn(&mut new_table, &a2).0 > next.0);
}

#[test]
fn id_exhaustion_never_wraps_or_restarts() {
    let next = AtomicU64::new(u64::MAX - 1);
    assert_eq!(allocate_id(&next), Ok(ProcessId(nz(u64::MAX - 1))));
    assert_eq!(allocate_id(&next), Ok(ProcessId(nz(u64::MAX))));
    assert_eq!(allocate_id(&next), Err(TableError::IdExhausted));
    assert_eq!(allocate_id(&next), Err(TableError::IdExhausted));
}

#[test]
fn lifecycle_is_default_deny_and_scope_and_table_bound() {
    let (mut t, a) = table(GRACE);
    let (_, foreign) = table(GRACE);
    let other_domain = IsolationDomainId(nz(10));
    let foreign_spawn = grant(&foreign, LifecycleScope::Spawn(domain()));
    let wrong_domain = grant(&a, LifecycleScope::Spawn(other_domain));
    for (proof, reason) in [
        (None, AuthorizationDenial::MissingCapability),
        (Some(&foreign_spawn), AuthorizationDenial::WrongTable),
        (Some(&wrong_domain), AuthorizationDenial::ScopeMismatch),
    ] {
        assert!(
            matches!(t.spawn(proof, domain(), limits()), Err(TableError::Denied { reason: actual, .. }) if actual == reason)
        );
        assert!(t.entries.is_empty());
    }

    let id = spawn(&mut t, &a);
    let other = spawn(&mut t, &a);
    let now = Instant::now();
    let run = grant(&a, LifecycleScope::Control(id, ControlCommand::Run));
    let foreign_run = grant(&foreign, LifecycleScope::Control(id, ControlCommand::Run));
    for cmd in [
        ControlCommand::Run,
        ControlCommand::Suspend,
        ControlCommand::Resume,
        ControlCommand::Kill,
    ] {
        let requested = LifecycleScope::Control(id, cmd);
        assert_eq!(
            t.control(None, id, cmd, now),
            Err(TableError::Denied {
                requested,
                presented: None,
                reason: AuthorizationDenial::MissingCapability,
            })
        );
    }
    for (proof, target, cmd, reason) in [
        (
            &run,
            other,
            ControlCommand::Run,
            AuthorizationDenial::ScopeMismatch,
        ),
        (
            &run,
            id,
            ControlCommand::Kill,
            AuthorizationDenial::ScopeMismatch,
        ),
        (
            &foreign_run,
            id,
            ControlCommand::Run,
            AuthorizationDenial::WrongTable,
        ),
    ] {
        assert!(
            matches!(t.control(Some(proof), target, cmd, now), Err(TableError::Denied { reason: actual, .. }) if actual == reason)
        );
    }
    assert_eq!(t.get(id).unwrap().state(), ProcessState::Spawned);
    assert_eq!(t.get(other).unwrap().state(), ProcessState::Spawned);
    for (cmd, expected) in [
        (ControlCommand::Run, ProcessState::Running),
        (ControlCommand::Suspend, ProcessState::Suspended),
        (ControlCommand::Resume, ProcessState::Running),
    ] {
        let cap = grant(&a, LifecycleScope::Control(id, cmd));
        let ControlOutcome::Transition(change) = t.control(Some(&cap), id, cmd, now).unwrap()
        else {
            panic!("unexpected stop")
        };
        assert_eq!(change.transition.to, expected);
        assert_eq!(change.grant.controller, ControllerId(nz(2)));
        assert_eq!(t.get(id).unwrap().state(), expected);
    }
}

#[test]
fn kill_waits_for_authorized_stop_and_accounting_receipts() {
    let (mut t, a) = table(GRACE);
    let id = spawn(&mut t, &a);
    let request = kill(&mut t, &a, id, Instant::now());
    assert_eq!(request.lifecycle.transition.to, ProcessState::Stopping);
    let reap = grant(&a, LifecycleScope::Reap(id));
    assert_eq!(t.reap(Some(&reap), id), Err(TableError::NotKilled(id)));
    let kill_cap = grant(&a, LifecycleScope::Control(id, ControlCommand::Kill));
    let wrong_id = spawn(&mut t, &a);
    let wrong_executor = grant(&a, LifecycleScope::ConfirmStop(wrong_id));
    for (proof, reason) in [
        (None, AuthorizationDenial::MissingCapability),
        (Some(&kill_cap), AuthorizationDenial::ScopeMismatch),
        (Some(&wrong_executor), AuthorizationDenial::ScopeMismatch),
    ] {
        assert!(
            matches!(t.confirm_stop(proof, request.ticket, evidence()), Err(TableError::Denied { reason: actual, .. }) if actual == reason)
        );
    }
    let executor = grant(&a, LifecycleScope::ConfirmStop(id));
    for incomplete in [
        StopEvidence {
            exit: None,
            ..evidence()
        },
        StopEvidence {
            effects_accounted: None,
            ..evidence()
        },
    ] {
        assert_eq!(
            t.confirm_stop(Some(&executor), request.ticket, incomplete),
            Err(TableError::IncompleteStopEvidence(id))
        );
        assert_eq!(t.get(id).unwrap().state(), ProcessState::Stopping);
    }
    let confirmed = t
        .confirm_stop(Some(&executor), request.ticket, evidence())
        .unwrap();
    assert_eq!(confirmed.lifecycle.transition.to, ProcessState::Killed);
    assert_eq!(confirmed.exit, evidence().exit.unwrap());
    assert_eq!(confirmed.escalation, None);
    assert_eq!(t.stop_status(id), None);
    assert_eq!(
        confirmed.effects_accounted,
        evidence().effects_accounted.unwrap()
    );
    assert_eq!(
        t.confirm_stop(Some(&executor), request.ticket, evidence()),
        Err(TableError::NotStopping(id))
    );
    assert!(matches!(t.reap(None, id), Err(TableError::Denied { .. })));
    t.reap(Some(&reap), id).unwrap();
    assert!(t.get(id).is_none());
}

#[test]
fn timeout_emits_one_auditable_escalation_without_finishing_the_stop() {
    let grace = Duration::from_millis(85);
    let (mut t, a) = table(grace);
    let id = spawn(&mut t, &a);
    let now = Instant::now();
    let request = kill(&mut t, &a, id, now);
    assert_eq!(request.deadline.duration_since(request.requested_at), grace);
    let kill_cap = grant(&a, LifecycleScope::Control(id, ControlCommand::Kill));
    assert!(matches!(
        t.control(Some(&kill_cap), id, ControlCommand::Kill, now + grace),
        Err(TableError::InvalidTransition(_))
    ));
    assert!(matches!(
        t.escalate_if_due(None, id, now + grace),
        Err(TableError::Denied { .. })
    ));
    let watchdog = grant(&a, LifecycleScope::EscalateStop(id));
    assert_eq!(t.escalate_if_due(Some(&watchdog), id, now), Ok(None));
    let escalation = t
        .escalate_if_due(Some(&watchdog), id, now + grace)
        .unwrap()
        .unwrap();
    assert_eq!(escalation.request, request);
    assert_eq!(escalation.observed_at, request.deadline);
    assert_eq!(escalation.action, EscalationAction::RequestHostForcedStop);
    assert_eq!(escalation.grant.scope, LifecycleScope::EscalateStop(id));
    assert_eq!(escalation.grant.controller, ControllerId(nz(4)));
    assert_eq!(
        t.escalate_if_due(Some(&watchdog), id, now + grace),
        Ok(None)
    );
    assert_eq!(t.get(id).unwrap().state(), ProcessState::Stopping);
    assert_eq!(
        t.stop_status(id),
        Some(StopStatus {
            request,
            escalation: Some(escalation)
        })
    );
    let executor = grant(&a, LifecycleScope::ConfirmStop(id));
    let confirmed = t
        .confirm_stop(Some(&executor), request.ticket, evidence())
        .unwrap();
    assert_eq!(confirmed.lifecycle.transition.to, ProcessState::Killed);
    assert_eq!(confirmed.escalation, Some(escalation));
    assert_eq!(t.stop_status(id), None);
}

#[test]
fn deadline_overflow_leaves_process_untouched() {
    let (mut t, a) = table(Duration::MAX);
    let id = spawn(&mut t, &a);
    let now = Instant::now();
    assert!(now.checked_add(Duration::MAX).is_none());
    let cap = grant(&a, LifecycleScope::Control(id, ControlCommand::Kill));
    assert_eq!(
        t.control(Some(&cap), id, ControlCommand::Kill, now),
        Err(TableError::DeadlineOverflow)
    );
    assert_eq!(t.get(id).unwrap().state(), ProcessState::Spawned);
    assert!(t.entries[&id].pending_stop.is_none());
}
