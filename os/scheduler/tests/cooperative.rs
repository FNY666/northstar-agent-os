use std::{
    cell::{Cell, RefCell},
    num::NonZeroU64,
    rc::Rc,
    thread,
    time::{Duration, Instant},
};

use northstar_os_core::{
    permissions::{GrantId, IssuerId},
    process::{IsolationDomainId, ProcessId, ProcessState},
    process_table::{
        ControlCommand, ControllerId, LifecycleAuthority, LifecycleScope, ProcessTable,
    },
    resources::ResourceLimits,
};
use northstar_os_scheduler::{Dispatch, ScheduleError, Scheduler, TaskExit, Yielder};

fn nz(n: u64) -> NonZeroU64 {
    NonZeroU64::new(n).unwrap()
}

fn table() -> (ProcessTable, LifecycleAuthority) {
    ProcessTable::new(IssuerId(nz(1)), Duration::from_secs(2))
}

fn register(t: &mut ProcessTable, authority: &LifecycleAuthority) -> ProcessId {
    let domain = IsolationDomainId(nz(1));
    let spawn = authority.grant(
        GrantId(nz(1)),
        ControllerId(nz(1)),
        LifecycleScope::Spawn(domain),
    );
    let limits = ResourceLimits {
        context_tokens: 0,
        tool_calls: 0,
        wall_time: Duration::ZERO,
    };
    let id = t
        .spawn(Some(&spawn), domain, limits)
        .unwrap()
        .lifecycle
        .transition
        .process
        .id;
    control(t, authority, id, ControlCommand::Run);
    id
}

fn control(
    t: &mut ProcessTable,
    authority: &LifecycleAuthority,
    id: ProcessId,
    command: ControlCommand,
) {
    let proof = authority.grant(
        GrantId(nz(2)),
        ControllerId(nz(1)),
        LifecycleScope::Control(id, command),
    );
    t.control(Some(&proof), id, command, Instant::now())
        .unwrap();
}

#[inline(never)]
fn nested_yield(yielder: &Yielder<'_>, local: &mut usize) {
    let old = *local;
    yielder.yield_now();
    // This stack frame and the caller's unique reference have to survive.
    *local += old;
}

#[test]
fn yielding_tasks_resume_live_frames_and_emit_abab() {
    let (mut t, authority) = table();
    let a = register(&mut t, &authority);
    let b = register(&mut t, &authority);
    let output = Rc::new(RefCell::new(String::new()));
    let starts = Rc::new(Cell::new(0));
    let mut scheduler = Scheduler::new(|| panic!("tasks must be ready"));
    for (id, label, initial) in [(a, 'A', 17), (b, 'B', 41)] {
        let (output, starts) = (Rc::clone(&output), Rc::clone(&starts));
        scheduler
            .attach(&t, id, move |y| {
                starts.set(starts.get() + 1);
                let mut local = initial;
                output.borrow_mut().push(label);
                nested_yield(y, &mut local);
                assert_eq!(local, 2 * initial);
                output.borrow_mut().push(label);
            })
            .unwrap();
    }
    for (expected, text) in [
        (Dispatch::Yielded(a), "A"),
        (Dispatch::Yielded(b), "AB"),
        (Dispatch::Exited(a, TaskExit::Returned), "ABA"),
        (Dispatch::Exited(b, TaskExit::Returned), "ABAB"),
    ] {
        assert_eq!(scheduler.step(&t).unwrap(), expected);
        assert_eq!(&*output.borrow(), text);
        assert_eq!(scheduler.current(), None);
    }
    assert_eq!(starts.get(), 2);
    println!("real task output: {}", output.borrow());
}

#[test]
fn exited_task_leaves_queue_and_does_not_claim_a_core_stop() {
    let (mut t, authority) = table();
    let a = register(&mut t, &authority);
    let b = register(&mut t, &authority);
    let exits = Rc::new(Cell::new(0));
    let counted = Rc::clone(&exits);
    let mut scheduler = Scheduler::new(|| {});
    scheduler
        .attach(&t, a, move |_| counted.set(counted.get() + 1))
        .unwrap();
    scheduler.attach(&t, b, |_| {}).unwrap();
    assert_eq!(
        scheduler.step(&t).unwrap(),
        Dispatch::Exited(a, TaskExit::Returned)
    );
    assert_eq!(scheduler.ready_count(), 1);
    assert!(matches!(scheduler.wake(&t, a), Err(ScheduleError::UnknownTask(id)) if id == a));
    assert!(
        matches!(scheduler.attach(&t, a, |_| {}), Err(ScheduleError::DuplicateTask(id)) if id == a)
    );
    assert_eq!(t.get(a).unwrap().state(), ProcessState::Running);
    assert_eq!(
        scheduler.step(&t).unwrap(),
        Dispatch::Exited(b, TaskExit::Returned)
    );
    assert_eq!(scheduler.step(&t).unwrap(), Dispatch::Idle);
    assert_eq!(scheduler.ready_count(), 0);
    assert_eq!(exits.get(), 1);
}

#[test]
fn empty_queue_invokes_the_idle_task() {
    let (t, _) = table();
    let count = Rc::new(Cell::new(0));
    let idle_count = Rc::clone(&count);
    let mut scheduler = Scheduler::new(move || idle_count.set(idle_count.get() + 1));
    assert_eq!(scheduler.step(&t).unwrap(), Dispatch::Idle);
    assert_eq!(count.get(), 1);
    assert_eq!(scheduler.current(), None);
}

#[test]
fn a_task_that_never_yields_is_not_preempted() {
    let (mut t, authority) = table();
    let a = register(&mut t, &authority);
    let b = register(&mut t, &authority);
    let events = Rc::new(RefCell::new(Vec::new()));
    let (a_events, b_events) = (Rc::clone(&events), Rc::clone(&events));
    let mut scheduler = Scheduler::new(|| {});
    scheduler
        .attach(&t, a, move |_| {
            a_events.borrow_mut().push("A-start");
            // The OS thread may sleep, but the cooperative scheduler has not
            // received a block/yield/exit event from A and must not run B.
            thread::sleep(Duration::from_millis(20));
            assert_eq!(*a_events.borrow(), ["A-start"]);
            a_events.borrow_mut().push("A-end");
        })
        .unwrap();
    scheduler
        .attach(&t, b, move |_| b_events.borrow_mut().push("B"))
        .unwrap();
    assert_eq!(
        scheduler.step(&t).unwrap(),
        Dispatch::Exited(a, TaskExit::Returned)
    );
    assert_eq!(*events.borrow(), ["A-start", "A-end"]);
    assert_eq!(
        scheduler.step(&t).unwrap(),
        Dispatch::Exited(b, TaskExit::Returned)
    );
    assert_eq!(*events.borrow(), ["A-start", "A-end", "B"]);
}

#[test]
fn blocking_task_is_parked_until_one_explicit_wake() {
    let (mut t, authority) = table();
    let a = register(&mut t, &authority);
    let b = register(&mut t, &authority);
    let after = Rc::new(Cell::new(false));
    let observed = Rc::clone(&after);
    let mut scheduler = Scheduler::new(|| {});
    scheduler
        .attach(&t, a, move |y| {
            y.block();
            observed.set(true);
        })
        .unwrap();
    scheduler.attach(&t, b, |_| {}).unwrap();
    assert_eq!(scheduler.step(&t).unwrap(), Dispatch::Blocked(a));
    assert_eq!(
        scheduler.step(&t).unwrap(),
        Dispatch::Exited(b, TaskExit::Returned)
    );
    assert_eq!(scheduler.step(&t).unwrap(), Dispatch::Idle);
    assert!(!after.get());
    assert!(scheduler.wake(&t, a).unwrap());
    assert!(!scheduler.wake(&t, a).unwrap());
    assert_eq!(scheduler.ready_count(), 1);
    assert_eq!(
        scheduler.step(&t).unwrap(),
        Dispatch::Exited(a, TaskExit::Returned)
    );
    assert!(after.get());
}

#[test]
fn a_stopping_core_process_is_skipped_not_resumed() {
    let (mut t, authority) = table();
    let a = register(&mut t, &authority);
    let mut scheduler = Scheduler::new(|| {});
    scheduler.attach(&t, a, |_| panic!("must not run")).unwrap();
    control(&mut t, &authority, a, ControlCommand::Kill);
    assert!(matches!(scheduler.wake(&t, a), Err(ScheduleError::NotRunnable(id)) if id == a));
    assert!(
        matches!(scheduler.step(&t).unwrap(), Dispatch::Detached(id, report)
        if id == a && report.state == northstar_os_scheduler::StackState::Unmapped)
    );
    assert_eq!(scheduler.step(&t).unwrap(), Dispatch::Idle);
    assert_eq!(scheduler.ready_count(), 0);
    assert_eq!(t.get(a).unwrap().state(), ProcessState::Stopping);
    assert!(matches!(scheduler.wake(&t, a), Err(ScheduleError::UnknownTask(id)) if id == a));
}

struct CountDrops(Rc<Cell<usize>>);

impl Drop for CountDrops {
    fn drop(&mut self) {
        self.0.set(self.0.get() + 1);
    }
}

fn cancellation(
    authority: &LifecycleAuthority,
    id: ProcessId,
) -> northstar_os_core::process_table::LifecycleCapability {
    authority.grant(
        GrantId(nz(4)),
        ControllerId(nz(1)),
        LifecycleScope::CancelTask(id),
    )
}

#[test]
fn cancelling_a_yielded_task_unwinds_locals_and_unmaps_its_stack() {
    use northstar_os_scheduler::{StackReport, StackState};

    let (mut t, authority) = table();
    let id = register(&mut t, &authority);
    let drops = Rc::new(Cell::new(0));
    let after = Rc::new(Cell::new(false));
    let (drop_count, reached) = (Rc::clone(&drops), Rc::clone(&after));
    let mut scheduler = Scheduler::new(|| {});
    scheduler
        .attach(&t, id, move |y| {
            let _outer = CountDrops(Rc::clone(&drop_count));
            let _inner = CountDrops(drop_count);
            y.yield_now();
            reached.set(true);
        })
        .unwrap();
    let probe = scheduler.stack_probe(id).unwrap();
    assert_eq!(scheduler.step(&t).unwrap(), Dispatch::Yielded(id));
    let proof = cancellation(&authority, id);
    let request = scheduler.request_cancel(&t, Some(&proof), id).unwrap();
    assert_eq!(request.grant.scope, LifecycleScope::CancelTask(id));
    assert!(request.newly_requested);
    assert_eq!(drops.get(), 0);
    assert_eq!(
        probe.report(),
        StackReport {
            state: StackState::Mapped,
            unmap_attempts: 0
        }
    );
    assert_eq!(
        scheduler.step(&t).unwrap(),
        Dispatch::Exited(id, TaskExit::Cancelled)
    );
    assert_eq!(drops.get(), 2);
    assert!(!after.get());
    assert_eq!(
        probe.report(),
        StackReport {
            state: StackState::Unmapped,
            unmap_attempts: 1
        }
    );
    assert_eq!(t.get(id).unwrap().state(), ProcessState::Running);
    assert_eq!(t.stop_status(id), None);
}

#[test]
fn cancelled_blocked_task_unwinds_only_when_woken() {
    use northstar_os_scheduler::StackState;

    let (mut t, authority) = table();
    let id = register(&mut t, &authority);
    let drops = Rc::new(Cell::new(0));
    let count = Rc::clone(&drops);
    let mut scheduler = Scheduler::new(|| {});
    scheduler
        .attach(&t, id, move |y| {
            let _guard = CountDrops(count);
            y.block();
            panic!("blocked task must unwind before post-block work");
        })
        .unwrap();
    let probe = scheduler.stack_probe(id).unwrap();
    assert_eq!(scheduler.step(&t).unwrap(), Dispatch::Blocked(id));
    let proof = cancellation(&authority, id);
    scheduler.request_cancel(&t, Some(&proof), id).unwrap();
    assert_eq!(scheduler.step(&t).unwrap(), Dispatch::Idle);
    assert_eq!(drops.get(), 0);
    assert_eq!(probe.report().state, StackState::Mapped);
    assert!(scheduler.wake(&t, id).unwrap());
    assert!(!scheduler.wake(&t, id).unwrap());
    assert_eq!(
        scheduler.step(&t).unwrap(),
        Dispatch::Exited(id, TaskExit::Cancelled)
    );
    assert_eq!(drops.get(), 1);
    assert_eq!(probe.report().state, StackState::Unmapped);
}

#[test]
fn stopping_with_live_frames_never_resumes_or_unmaps_even_after_host_ack() {
    use northstar_os_core::process_table::{
        ControlOutcome, EffectLedgerReceiptId, ExitReceiptId, StopEvidence,
    };
    use northstar_os_scheduler::{StackReport, StackState};

    let (mut t, authority) = table();
    let id = register(&mut t, &authority);
    let drops = Rc::new(Cell::new(0));
    let after = Rc::new(Cell::new(false));
    let (count, reached) = (Rc::clone(&drops), Rc::clone(&after));
    let mut scheduler = Scheduler::new(|| {});
    scheduler
        .attach(&t, id, move |y| {
            let _guard = CountDrops(count);
            y.yield_now();
            reached.set(true);
        })
        .unwrap();
    let probe = scheduler.stack_probe(id).unwrap();
    assert_eq!(scheduler.step(&t).unwrap(), Dispatch::Yielded(id));
    let cancel = cancellation(&authority, id);
    scheduler.request_cancel(&t, Some(&cancel), id).unwrap();
    let kill = authority.grant(
        GrantId(nz(5)),
        ControllerId(nz(1)),
        LifecycleScope::Control(id, ControlCommand::Kill),
    );
    let ControlOutcome::StopRequested(stop) = t
        .control(Some(&kill), id, ControlCommand::Kill, Instant::now())
        .unwrap()
    else {
        panic!("expected stop request")
    };
    let retained = StackReport {
        state: StackState::RetainedLiveFrames,
        unmap_attempts: 0,
    };
    assert_eq!(
        scheduler.step(&t).unwrap(),
        Dispatch::Detached(id, retained)
    );
    assert_eq!(t.get(id).unwrap().state(), ProcessState::Stopping);
    assert_eq!(drops.get(), 0);
    assert!(!after.get());
    let confirm = authority.grant(
        GrantId(nz(6)),
        ControllerId(nz(2)),
        LifecycleScope::ConfirmStop(id),
    );
    t.confirm_stop(
        Some(&confirm),
        stop.ticket,
        StopEvidence {
            exit: Some(ExitReceiptId(nz(8))),
            effects_accounted: Some(EffectLedgerReceiptId(nz(9))),
        },
    )
    .unwrap();
    assert_eq!(t.get(id).unwrap().state(), ProcessState::Killed);
    assert_eq!(scheduler.step(&t).unwrap(), Dispatch::Idle);
    assert_eq!(probe.report(), retained);
}

#[test]
fn retired_stack_is_not_reclaimed_twice() {
    use northstar_os_scheduler::{StackReport, StackState};

    let (mut t, authority) = table();
    let id = register(&mut t, &authority);
    let mut scheduler = Scheduler::new(|| {});
    scheduler.attach(&t, id, |y| y.yield_now()).unwrap();
    assert_eq!(scheduler.step(&t).unwrap(), Dispatch::Yielded(id));
    let proof = cancellation(&authority, id);
    assert!(
        scheduler
            .request_cancel(&t, Some(&proof), id)
            .unwrap()
            .newly_requested
    );
    assert!(
        !scheduler
            .request_cancel(&t, Some(&proof), id)
            .unwrap()
            .newly_requested
    );
    assert_eq!(
        scheduler.step(&t).unwrap(),
        Dispatch::Exited(id, TaskExit::Cancelled)
    );
    let report = StackReport {
        state: StackState::Unmapped,
        unmap_attempts: 1,
    };
    let probe = scheduler.stack_probe(id).unwrap();
    assert_eq!(probe.report(), report);
    assert!(
        matches!(scheduler.request_cancel(&t, Some(&proof), id), Err(ScheduleError::UnknownTask(actual)) if actual == id)
    );
    assert!(
        matches!(scheduler.wake(&t, id), Err(ScheduleError::UnknownTask(actual)) if actual == id)
    );
    assert!(
        matches!(scheduler.attach(&t, id, |_| {}), Err(ScheduleError::DuplicateTask(actual)) if actual == id)
    );
    control(&mut t, &authority, id, ControlCommand::Kill);
    assert_eq!(scheduler.step(&t).unwrap(), Dispatch::Idle);
    drop(scheduler);
    assert_eq!(probe.report(), report);
}

#[test]
fn missing_foreign_and_wrong_scope_caps_cannot_cancel() {
    use northstar_os_core::process_table::{AuthorizationDenial, TableError};

    let (mut t, authority) = table();
    let (_, foreign) = table();
    let id = register(&mut t, &authority);
    let other = register(&mut t, &authority);
    let mut scheduler = Scheduler::new(|| {});
    scheduler.attach(&t, id, |y| y.yield_now()).unwrap();
    assert_eq!(scheduler.step(&t).unwrap(), Dispatch::Yielded(id));
    let foreign_cap = cancellation(&foreign, id);
    let other_cap = cancellation(&authority, other);
    let kill = authority.grant(
        GrantId(nz(5)),
        ControllerId(nz(1)),
        LifecycleScope::Control(id, ControlCommand::Kill),
    );
    for (cap, expected) in [
        (None, AuthorizationDenial::MissingCapability),
        (Some(&foreign_cap), AuthorizationDenial::WrongTable),
        (Some(&other_cap), AuthorizationDenial::ScopeMismatch),
        (Some(&kill), AuthorizationDenial::ScopeMismatch),
    ] {
        assert!(matches!(scheduler.request_cancel(&t, cap, id),
            Err(ScheduleError::Authorization(TableError::Denied { reason, .. })) if reason == expected));
    }
    assert_eq!(
        scheduler.step(&t).unwrap(),
        Dispatch::Exited(id, TaskExit::Returned)
    );
}

#[test]
fn cancelling_before_entry_drops_captures_without_running_the_task() {
    use northstar_os_scheduler::StackState;

    let (mut t, authority) = table();
    let id = register(&mut t, &authority);
    let drops = Rc::new(Cell::new(0));
    let entered = Rc::new(Cell::new(false));
    let capture = CountDrops(Rc::clone(&drops));
    let reached = Rc::clone(&entered);
    let mut scheduler = Scheduler::new(|| {});
    scheduler
        .attach(&t, id, move |_| {
            reached.set(true);
            drop(capture);
        })
        .unwrap();
    let proof = cancellation(&authority, id);
    scheduler.request_cancel(&t, Some(&proof), id).unwrap();
    assert_eq!(
        scheduler.step(&t).unwrap(),
        Dispatch::Exited(id, TaskExit::Cancelled)
    );
    assert_eq!(drops.get(), 1);
    assert!(!entered.get());
    assert_eq!(
        scheduler.stack_probe(id).unwrap().report().state,
        StackState::Unmapped
    );
}

#[test]
fn stopping_is_detected_even_for_a_blocked_task_not_on_the_queue() {
    use northstar_os_scheduler::StackState;

    let (mut t, authority) = table();
    let id = register(&mut t, &authority);
    let mut scheduler = Scheduler::new(|| {});
    scheduler
        .attach(&t, id, |y| {
            y.block();
            panic!("must not resume a Stopping fiber");
        })
        .unwrap();
    assert_eq!(scheduler.step(&t).unwrap(), Dispatch::Blocked(id));
    assert_eq!(scheduler.ready_count(), 0);
    control(&mut t, &authority, id, ControlCommand::Kill);
    assert!(
        matches!(scheduler.step(&t).unwrap(), Dispatch::Detached(actual, report)
        if actual == id && report.state == StackState::RetainedLiveFrames && report.unmap_attempts == 0)
    );
    assert_eq!(scheduler.step(&t).unwrap(), Dispatch::Idle);
}

mod native_preemption {
    use super::*;
    use northstar_os_scheduler::{ComputeProbe, NativeOp, StackState};

    const SLICE: Duration = Duration::from_micros(100);

    fn cancel(s: &mut Scheduler, t: &ProcessTable, a: &LifecycleAuthority, id: ProcessId) {
        let proof = a.grant(
            GrantId(nz(7)),
            ControllerId(nz(1)),
            LifecycleScope::CancelTask(id),
        );
        s.request_cancel(t, Some(&proof), id).unwrap();
    }

    #[test]
    fn real_infinite_spin_and_cooperative_task_emit_abab() {
        let (mut t, authority) = table();
        let a = register(&mut t, &authority);
        let b = register(&mut t, &authority);
        let mut s = Scheduler::new(|| panic!("idle"));
        let probe = ComputeProbe::default();
        s.attach_native(&t, a, SLICE, vec![NativeOp::Spin], probe.clone())
            .unwrap();
        let events = Rc::new(Cell::new(0));
        let b_events = Rc::clone(&events);
        s.attach(&t, b, move |y| {
            let mut intact = 0x531u32;
            b_events.set(b_events.get() + 1);
            nested_yield(y, &mut 15);
            intact += b_events.get();
            assert_eq!(intact, 0x532);
            b_events.set(b_events.get() + 1);
        })
        .unwrap();
        s.set_preemption(true);
        let mut text = String::new();
        let mut last = 0;
        for expected in [
            Dispatch::Preempted(a),
            Dispatch::Yielded(b),
            Dispatch::Preempted(a),
            Dispatch::Exited(b, TaskExit::Returned),
        ] {
            let dispatch = s.step(&t).unwrap();
            assert_eq!(dispatch, expected);
            match dispatch {
                Dispatch::Preempted(_) => {
                    assert!(probe.iterations() > last);
                    last = probe.iterations();
                    text.push('A');
                }
                _ => text.push('B'),
            }
        }
        assert_eq!(text, "ABAB");
        assert_eq!(events.get(), 2);
        let stack = s.stack_probe(a).unwrap();
        assert_eq!(stack.report().state, StackState::Mapped);
        cancel(&mut s, &t, &authority, a);
        assert_eq!(
            s.step(&t).unwrap(),
            Dispatch::Exited(a, TaskExit::Cancelled)
        );
        assert_eq!(probe.guard_drops(), 1);
        assert_eq!(stack.report().state, StackState::Unmapped);
        assert_eq!(stack.report().unmap_attempts, 1);
    }

    #[test]
    fn two_infinite_jobs_get_exactly_one_dispatch_in_each_pair() {
        let (mut t, authority) = table();
        let a = register(&mut t, &authority);
        let b = register(&mut t, &authority);
        let mut s = Scheduler::new(|| panic!("idle"));
        let probes = [ComputeProbe::default(), ComputeProbe::default()];
        s.attach_native(&t, a, SLICE, vec![NativeOp::Spin], probes[0].clone())
            .unwrap();
        s.attach_native(&t, b, SLICE * 2, vec![NativeOp::Spin], probes[1].clone())
            .unwrap();
        s.set_preemption(true);
        let mut last = [0, 0];
        for i in 0..64 {
            let index = i % 2;
            assert_eq!(s.step(&t).unwrap(), Dispatch::Preempted([a, b][index]));
            assert!(probes[index].iterations() > last[index]);
            assert_eq!(probes[1 - index].iterations(), last[1 - index]);
            last[index] = probes[index].iterations();
            assert_eq!(s.ready_count(), 2);
        }
        for id in [a, b] {
            cancel(&mut s, &t, &authority, id);
        }
        for id in [a, b] {
            assert_eq!(
                s.step(&t).unwrap(),
                Dispatch::Exited(id, TaskExit::Cancelled)
            );
        }
    }

    #[test]
    fn disabling_after_a_preemption_restores_pure_cooperation() {
        let (mut t, authority) = table();
        let id = register(&mut t, &authority);
        let mut s = Scheduler::new(|| panic!("idle"));
        let probe = ComputeProbe::default();
        s.attach_native(
            &t,
            id,
            SLICE,
            vec![
                NativeOp::Compute(nz(50_000_000)),
                NativeOp::Yield,
                NativeOp::Compute(nz(40_000_000)),
            ],
            probe.clone(),
        )
        .unwrap();
        s.set_preemption(true);
        assert_eq!(s.step(&t).unwrap(), Dispatch::Preempted(id));
        s.set_preemption(false);
        assert_eq!(s.step(&t).unwrap(), Dispatch::Yielded(id));
        assert_eq!(probe.iterations(), 50_000_000);
        assert_eq!(
            s.step(&t).unwrap(),
            Dispatch::Exited(id, TaskExit::Returned)
        );
        assert_eq!(probe.iterations(), 90_000_000);
        assert_eq!(probe.guard_drops(), 1);
    }

    #[test]
    fn preempted_stack_survives_1024_switches_then_unwinds_and_unmaps_once() {
        let (mut t, authority) = table();
        let id = register(&mut t, &authority);
        let mut s = Scheduler::new(|| {});
        let probe = ComputeProbe::default();
        s.attach_native(&t, id, SLICE, vec![NativeOp::Spin], probe.clone())
            .unwrap();
        s.set_preemption(true);
        let stack = s.stack_probe(id).unwrap();
        let mut previous = 0;
        for _ in 0..1024 {
            assert_eq!(s.step(&t).unwrap(), Dispatch::Preempted(id));
            assert!(probe.iterations() > previous);
            previous = probe.iterations();
            assert_eq!(stack.report().state, StackState::Mapped);
            assert_eq!(stack.report().unmap_attempts, 0);
            assert_eq!(probe.guard_drops(), 0);
        }
        cancel(&mut s, &t, &authority, id);
        assert_eq!(
            s.step(&t).unwrap(),
            Dispatch::Exited(id, TaskExit::Cancelled)
        );
        assert_eq!(s.step(&t).unwrap(), Dispatch::Idle);
        drop(s);
        assert_eq!(probe.guard_drops(), 1);
        assert_eq!(stack.report().state, StackState::Unmapped);
        assert_eq!(stack.report().unmap_attempts, 1);
    }
    #[test]
    fn logical_stopping_never_resumes_or_unmaps_a_live_signal_frame() {
        let (mut t, authority) = table();
        let id = register(&mut t, &authority);
        let mut s = Scheduler::new(|| {});
        let probe = ComputeProbe::default();
        s.attach_native(&t, id, SLICE, vec![NativeOp::Spin], probe.clone())
            .unwrap();
        s.set_preemption(true);
        let stack = s.stack_probe(id).unwrap();
        assert_eq!(s.step(&t).unwrap(), Dispatch::Preempted(id));
        let last = probe.iterations();
        control(&mut t, &authority, id, ControlCommand::Kill);
        assert!(
            matches!(s.step(&t).unwrap(), Dispatch::Detached(actual, report) if actual == id && report.state == StackState::RetainedLiveFrames)
        );
        assert_eq!(probe.iterations(), last);
        assert_eq!(probe.guard_drops(), 0);
        assert_eq!(stack.report().unmap_attempts, 0);
    }

    #[test]
    fn zero_slice_is_rejected_without_inserting_a_task() {
        let (mut t, authority) = table();
        let id = register(&mut t, &authority);
        let mut s = Scheduler::new(|| {});
        assert!(matches!(
            s.attach_native(&t, id, Duration::ZERO, vec![], ComputeProbe::default()),
            Err(ScheduleError::InvalidTimeSlice)
        ));
        assert_eq!(s.ready_count(), 0);
        assert!(s.stack_probe(id).is_none());
    }
    #[test]
    fn a_woken_tail_task_waits_no_more_than_three_of_four_ready_dispatches() {
        let (mut t, authority) = table();
        let ids = std::array::from_fn::<_, 4, _>(|_| register(&mut t, &authority));
        let mut s = Scheduler::new(|| panic!("idle"));
        for (index, id) in ids.into_iter().enumerate() {
            let mut program = if index == 0 {
                vec![NativeOp::Block]
            } else {
                vec![]
            };
            program.push(NativeOp::Spin);
            s.attach_native(&t, id, SLICE, program, ComputeProbe::default())
                .unwrap();
        }
        // Establish the parked state cooperatively, without a timer.
        assert_eq!(s.step(&t).unwrap(), Dispatch::Blocked(ids[0]));
        assert!(s.wake(&t, ids[0]).unwrap());
        s.set_preemption(true);
        let order = [ids[1], ids[2], ids[3], ids[0]];
        for id in order.into_iter().cycle().take(12) {
            assert_eq!(s.step(&t).unwrap(), Dispatch::Preempted(id));
        }
        for id in ids {
            cancel(&mut s, &t, &authority, id);
        }
        for id in order {
            assert_eq!(
                s.step(&t).unwrap(),
                Dispatch::Exited(id, TaskExit::Cancelled)
            );
        }
    }

    #[test]
    fn the_same_native_work_is_interrupted_or_finishes_according_to_its_slice() {
        let (mut t, authority) = table();
        let a = register(&mut t, &authority);
        let b = register(&mut t, &authority);
        let mut s = Scheduler::new(|| panic!("idle"));
        let job = || vec![NativeOp::Compute(nz(60_000_000))];
        let probe = ComputeProbe::default();
        s.attach_native(&t, a, SLICE, job(), probe.clone()).unwrap();
        s.attach_native(
            &t,
            b,
            Duration::from_secs(10),
            job(),
            ComputeProbe::default(),
        )
        .unwrap();
        s.set_preemption(true);
        assert_eq!(s.step(&t).unwrap(), Dispatch::Preempted(a));
        assert_eq!(s.step(&t).unwrap(), Dispatch::Exited(b, TaskExit::Returned));
        let mut interruptions = 1;
        loop {
            match s.step(&t).unwrap() {
                Dispatch::Preempted(actual) if actual == a => interruptions += 1,
                Dispatch::Exited(actual, TaskExit::Returned) if actual == a => break,
                event => panic!("unexpected dispatch: {event:?}"),
            }
        }
        assert!(interruptions >= 2);
        assert_eq!(probe.iterations(), 60_000_000);
        assert_eq!(probe.guard_drops(), 1);
    }
}
