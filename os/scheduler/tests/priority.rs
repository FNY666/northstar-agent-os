use northstar_os_core::{
    permissions::{GrantId, IssuerId},
    process::{IsolationDomainId, Priority, ProcessId},
    process_table::{
        ControlCommand, ControllerId, LifecycleAuthority, LifecycleCapability, LifecycleScope,
        ProcessTable, TableError,
    },
    resources::ResourceLimits,
};
use northstar_os_scheduler::{
    ComputeProbe, Dispatch, NativeOp, Scheduler, StackState, TaskExit, AGING_DISPATCHES,
};
use std::{
    num::NonZeroU64,
    thread,
    time::{Duration, Instant},
};

fn nz(n: u64) -> NonZeroU64 {
    NonZeroU64::new(n).unwrap()
}
fn setup() -> (ProcessTable, LifecycleAuthority) {
    ProcessTable::new(IssuerId(nz(1)), Duration::from_secs(10))
}
fn proof(a: &LifecycleAuthority, scope: LifecycleScope) -> LifecycleCapability {
    a.grant(GrantId(nz(8)), ControllerId(nz(9)), scope)
}
fn process(t: &mut ProcessTable, a: &LifecycleAuthority, priority: Priority) -> ProcessId {
    let domain = IsolationDomainId(nz(1));
    let spawn = proof(a, LifecycleScope::Spawn(domain));
    let id = t
        .spawn_with_priority(
            Some(&spawn),
            domain,
            ResourceLimits {
                context_tokens: 0,
                tool_calls: 0,
                wall_time: Duration::ZERO,
            },
            priority,
        )
        .unwrap()
        .lifecycle
        .transition
        .process
        .id;
    control(t, a, id, ControlCommand::Run);
    id
}
fn control(t: &mut ProcessTable, a: &LifecycleAuthority, id: ProcessId, command: ControlCommand) {
    let p = proof(a, LifecycleScope::Control(id, command));
    t.control(Some(&p), id, command, Instant::now()).unwrap();
}
fn cancel(t: &ProcessTable, a: &LifecycleAuthority, s: &mut Scheduler, id: ProcessId) {
    let p = proof(a, LifecycleScope::CancelTask(id));
    s.request_cancel(t, Some(&p), id).unwrap();
}

#[test]
fn base_priority_precedes_insertion_order_with_fifo_for_the_same_class() {
    let (mut t, a) = setup();
    let mut s = Scheduler::new(|| {});
    let low = process(&mut t, &a, Priority::Low);
    let a_high = process(&mut t, &a, Priority::High);
    let b_high = process(&mut t, &a, Priority::High);
    let normal = process(&mut t, &a, Priority::Normal);
    for id in [low, a_high, normal, b_high] {
        s.attach(&t, id, |_| {}).unwrap();
    }
    for id in [a_high, b_high, normal, low] {
        assert_eq!(
            s.step(&t).unwrap(),
            Dispatch::Exited(id, TaskExit::Returned)
        );
    }
}

#[test]
fn continuously_ready_low_runs_within_aging_plus_earlier_fifo_entries() {
    let (mut t, a) = setup();
    let mut s = Scheduler::new(|| {});
    s.set_preemption(true);
    let h1 = process(&mut t, &a, Priority::High);
    let h2 = process(&mut t, &a, Priority::High);
    let low = process(&mut t, &a, Priority::Low);
    let slice = Duration::from_micros(100);
    for id in [h1, h2, low] {
        s.attach_native(&t, id, slice, vec![NativeOp::Spin], ComputeProbe::default())
            .unwrap();
    }
    let bound = AGING_DISPATCHES as usize + 2;
    let mut waiting = 0;
    let mut low_turns = 0;
    for _ in 0..60 {
        if s.step(&t).unwrap() == Dispatch::Preempted(low) {
            assert!(waiting <= bound, "waited {waiting}, bound {bound}");
            low_turns += 1;
            waiting = 0;
        } else {
            waiting += 1;
            assert!(waiting <= bound);
        }
    }
    assert!(low_turns >= 10);
    for id in [h1, h2, low] {
        cancel(&t, &a, &mut s, id);
    }
    for _ in 0..3 {
        assert!(matches!(
            s.step(&t).unwrap(),
            Dispatch::Exited(_, TaskExit::Cancelled)
        ));
    }
}

#[test]
fn changing_already_queued_priority_requires_an_exact_same_table_capability() {
    let (mut t, a) = setup();
    let (_, foreign) = setup();
    let normal = process(&mut t, &a, Priority::Normal);
    let low = process(&mut t, &a, Priority::Low);
    let mut s = Scheduler::new(|| {});
    for id in [normal, low] {
        s.attach(&t, id, |_| {}).unwrap();
    }
    let denied = [
        None,
        Some(proof(&a, LifecycleScope::CancelTask(low))),
        Some(proof(&a, LifecycleScope::SetPriority(normal))),
        Some(proof(&foreign, LifecycleScope::SetPriority(low))),
    ];
    for cap in &denied {
        assert!(matches!(
            t.set_priority(cap.as_ref(), low, Priority::High),
            Err(TableError::Denied { .. })
        ));
        assert_eq!(t.get(low).unwrap().priority(), Priority::Low);
    }
    let cap = proof(&a, LifecycleScope::SetPriority(low));
    let changed = t.set_priority(Some(&cap), low, Priority::High).unwrap();
    assert_eq!(
        (changed.previous, changed.next),
        (Priority::Low, Priority::High)
    );
    assert_eq!(
        s.step(&t).unwrap(),
        Dispatch::Exited(low, TaskExit::Returned)
    );
    assert_eq!(
        s.step(&t).unwrap(),
        Dispatch::Exited(normal, TaskExit::Returned)
    );
}

#[test]
fn a_new_high_wake_interrupts_a_running_native_low_before_its_slice_expires() {
    let (mut t, a) = setup();
    let mut s = Scheduler::new(|| {});
    let high = process(&mut t, &a, Priority::High);
    let low = process(&mut t, &a, Priority::Low);
    s.attach(&t, high, |y| y.block()).unwrap();
    assert_eq!(s.step(&t).unwrap(), Dispatch::Blocked(high));
    let probe = ComputeProbe::default();
    let progress = probe.progress();
    s.attach_native(
        &t,
        low,
        Duration::from_secs(3),
        vec![NativeOp::Spin],
        probe.clone(),
    )
    .unwrap();
    s.set_preemption(true);
    let wake = s.wake_handle(high).unwrap();
    let source = thread::spawn(move || {
        let since = Instant::now();
        while progress.iterations() == 0 {
            assert!(
                since.elapsed() < Duration::from_secs(2),
                "low must enter native computation before wake"
            );
            thread::yield_now();
        }
        assert!(wake.notify().unwrap());
        assert!(!wake.notify().unwrap());
    });
    assert_eq!(s.step(&t).unwrap(), Dispatch::PriorityPreempted(low));
    source.join().unwrap();
    assert!(probe.iterations() > 0);
    assert_eq!(
        s.step(&t).unwrap(),
        Dispatch::Exited(high, TaskExit::Returned)
    );
    let stack = s.stack_probe(low).unwrap();
    cancel(&t, &a, &mut s, low);
    assert_eq!(
        s.step(&t).unwrap(),
        Dispatch::Exited(low, TaskExit::Cancelled)
    );
    assert_eq!(probe.guard_drops(), 1);
    assert_eq!(stack.report().state, StackState::Unmapped);
    assert_eq!(stack.report().unmap_attempts, 1);
}

#[test]
fn a_stopping_high_task_never_resumes_even_with_a_pending_wake() {
    let (mut t, a) = setup();
    let mut s = Scheduler::new(|| {});
    let high = process(&mut t, &a, Priority::High);
    let normal = process(&mut t, &a, Priority::Normal);
    s.attach(&t, high, |y| {
        y.block();
        panic!("Stopping task resumed");
    })
    .unwrap();
    s.attach(&t, normal, |_| {}).unwrap();
    assert_eq!(s.step(&t).unwrap(), Dispatch::Blocked(high));
    let wake = s.wake_handle(high).unwrap();
    assert!(wake.notify().unwrap());
    control(&mut t, &a, high, ControlCommand::Kill);
    let cap = proof(&a, LifecycleScope::SetPriority(high));
    assert!(
        matches!(t.set_priority(Some(&cap), high, Priority::Low), Err(TableError::PriorityStopped(id)) if id == high)
    );
    assert!(
        matches!(s.step(&t).unwrap(), Dispatch::Detached(id, report) if id == high && report.state == StackState::RetainedLiveFrames && report.unmap_attempts == 0)
    );
    assert!(!wake.notify().unwrap());
    assert_eq!(
        s.step(&t).unwrap(),
        Dispatch::Exited(normal, TaskExit::Returned)
    );
}

#[test]
fn aged_low_turn_keeps_its_slice_despite_a_new_high_notification() {
    let (mut t, a) = setup();
    let mut s = Scheduler::new(|| {});
    let parked = process(&mut t, &a, Priority::High);
    let spinner = process(&mut t, &a, Priority::High);
    let low = process(&mut t, &a, Priority::Low);
    s.attach(&t, parked, |y| y.block()).unwrap();
    assert_eq!(s.step(&t).unwrap(), Dispatch::Blocked(parked));
    s.attach(&t, spinner, |y| {
        for _ in 0..AGING_DISPATCHES {
            y.yield_now();
        }
    })
    .unwrap();
    let probe = ComputeProbe::default();
    let progress = probe.progress();
    s.attach_native(
        &t,
        low,
        Duration::from_millis(100),
        vec![NativeOp::Spin],
        probe.clone(),
    )
    .unwrap();
    s.set_preemption(true);
    for _ in 0..AGING_DISPATCHES {
        assert_eq!(s.step(&t).unwrap(), Dispatch::Yielded(spinner));
    }
    let wake = s.wake_handle(parked).unwrap();
    let source = thread::spawn(move || {
        let start = Instant::now();
        while progress.iterations() == 0 {
            assert!(start.elapsed() < Duration::from_secs(2));
            thread::yield_now();
        }
        assert!(wake.notify().unwrap());
    });
    assert_eq!(s.step(&t).unwrap(), Dispatch::Preempted(low));
    source.join().unwrap();
    assert!(probe.iterations() > 0);
    assert_eq!(
        s.step(&t).unwrap(),
        Dispatch::Exited(spinner, TaskExit::Returned)
    );
    assert_eq!(
        s.step(&t).unwrap(),
        Dispatch::Exited(parked, TaskExit::Returned)
    );
    cancel(&t, &a, &mut s, low);
    assert_eq!(
        s.step(&t).unwrap(),
        Dispatch::Exited(low, TaskExit::Cancelled)
    );
}
