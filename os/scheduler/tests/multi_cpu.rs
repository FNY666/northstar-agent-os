use northstar_os_context::{available_cpus, current_cpu};
use northstar_os_core::{
    budget::{Budget, BudgetEvent, BudgetScope},
    permissions::{GrantId, IssuerId},
    process::{IsolationDomainId, Priority, ProcessId, ProcessState},
    process_table::{
        ControlCommand, ControllerId, LifecycleAuthority, LifecycleCapability, LifecycleScope,
        ProcessTable, TableError,
    },
    resources::ResourceLimits,
};
use northstar_os_scheduler::{
    multi::{MultiError, MultiScheduler, STEAL_LIMIT, VICTIM_RESERVE},
    ComputeProbe, Dispatch, NativeOp, StackState, TaskExit,
};
use std::{
    collections::HashSet,
    num::NonZeroU64,
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc, Arc, Barrier,
    },
    thread,
    time::{Duration, Instant},
};

const LONG: Duration = Duration::from_secs(3);
fn two() -> Option<[usize; 2]> {
    let cpus = available_cpus().unwrap();
    if cpus.len() < 2 {
        assert!(
            std::env::var_os("NORTHSTAR_REQUIRE_TWO_CPUS").is_none(),
            "two CPUs required, available: {cpus:?}"
        );
        eprintln!("real two-CPU integration not exercised: only {cpus:?} available");
        return None;
    }
    Some([cpus[0], cpus[1]])
}
fn nz(n: u64) -> NonZeroU64 {
    NonZeroU64::new(n).unwrap()
}
fn domain() -> IsolationDomainId {
    IsolationDomainId(nz(1))
}
fn limits() -> ResourceLimits {
    ResourceLimits {
        context_tokens: 0,
        tool_calls: 0,
        wall_time: Duration::ZERO,
    }
}
fn proof(a: &LifecycleAuthority, scope: LifecycleScope) -> LifecycleCapability {
    a.grant(GrantId(nz(8)), ControllerId(nz(9)), scope)
}
fn start(t: &mut ProcessTable, a: &LifecycleAuthority, id: ProcessId) {
    let command = ControlCommand::Run;
    t.control(
        Some(&proof(a, LifecycleScope::Control(id, command))),
        id,
        command,
        Instant::now(),
    )
    .unwrap();
}
fn setup() -> (ProcessTable, LifecycleAuthority) {
    ProcessTable::new(IssuerId(nz(1)), LONG)
}
fn proc(t: &mut ProcessTable, a: &LifecycleAuthority, p: Priority) -> ProcessId {
    let id = t
        .spawn_with_priority(
            Some(&proof(a, LifecycleScope::Spawn(domain()))),
            domain(),
            limits(),
            p,
        )
        .unwrap()
        .lifecycle
        .transition
        .process
        .id;
    start(t, a, id);
    id
}
fn await_condition(mut ready: impl FnMut() -> bool) {
    let until = Instant::now() + LONG;
    while !ready() {
        assert!(
            Instant::now() < until,
            "timed out waiting for native progress"
        );
        thread::yield_now();
    }
}
fn done(id: ProcessId) -> Dispatch {
    Dispatch::Exited(id, TaskExit::Returned)
}

#[test]
fn two_bound_native_workers_make_progress_with_overlapping_timer_sessions() {
    let Some([cpu0, cpu1]) = two() else { return };
    let (mut table, a) = setup();
    let jobs = [
        proc(&mut table, &a, Priority::Normal),
        proc(&mut table, &a, Priority::Normal),
    ];
    let scheduler = MultiScheduler::new(table, vec![cpu0, cpu1]).unwrap();
    let barrier = Barrier::new(3);
    let probes = [ComputeProbe::default(), ComputeProbe::default()];
    let n = 300_000_000;
    for (i, cpu) in [cpu0, cpu1].into_iter().enumerate() {
        scheduler
            .attach_native(
                cpu,
                jobs[i],
                true,
                Duration::from_millis(35),
                vec![NativeOp::Compute(nz(n))],
                probes[i].clone(),
            )
            .unwrap();
    }
    thread::scope(|scope| {
        let workers: Vec<_> = [cpu0, cpu1]
            .into_iter()
            .enumerate()
            .map(|(i, cpu)| {
                let scheduler = &scheduler;
                let barrier = &barrier;
                scope.spawn(move || {
                    let mut driver = scheduler.bind(cpu).unwrap();
                    assert_eq!(current_cpu().unwrap(), cpu);
                    barrier.wait();
                    let first = driver.step().unwrap();
                    assert_eq!(first.dispatch, Dispatch::Preempted(jobs[i]));
                    loop {
                        let step = driver.step().unwrap();
                        assert_eq!(step.cpu, cpu);
                        assert_eq!(step.stolen_from, None);
                        if step.dispatch == done(jobs[i]) {
                            break;
                        }
                        assert_eq!(step.dispatch, Dispatch::Preempted(jobs[i]));
                    }
                    assert_eq!(current_cpu().unwrap(), cpu);
                    thread::current().id()
                })
            })
            .collect();
        barrier.wait();
        await_condition(|| probes.iter().all(|p| p.iterations() > 0));
        let mut threads = workers.into_iter().map(|w| w.join().unwrap());
        assert_ne!(threads.next(), threads.next());
    });
    for p in probes {
        assert_eq!(p.iterations(), n);
        assert_eq!(p.guard_drops(), 1);
    }
}

#[test]
fn idle_cpu_steals_one_unpinned_job_leaves_one_and_routes_its_later_wake() {
    let Some([cpu0, cpu1]) = two() else { return };
    let (mut table, a) = setup();
    let mobile = proc(&mut table, &a, Priority::Normal);
    let pinned = proc(&mut table, &a, Priority::Normal);
    let scheduler = MultiScheduler::new(table, vec![cpu0, cpu1]).unwrap();
    let wake = scheduler
        .attach_native(
            cpu0,
            mobile,
            false,
            LONG,
            vec![NativeOp::Block, NativeOp::Compute(nz(42))],
            ComputeProbe::default(),
        )
        .unwrap();
    scheduler
        .attach_native(
            cpu0,
            pinned,
            true,
            LONG,
            vec![NativeOp::Compute(nz(1))],
            ComputeProbe::default(),
        )
        .unwrap();
    let (tx, rx) = mpsc::channel();
    let (finish_tx, finish_rx) = mpsc::channel();
    thread::scope(|scope| {
        let scheduler_ref = &scheduler;
        let worker = scope.spawn(move || {
            let mut d = scheduler_ref.bind(cpu1).unwrap();
            let stolen = d.step().unwrap();
            assert_eq!(stolen.stolen_from, Some(cpu0));
            assert_eq!(stolen.dispatch, Dispatch::Blocked(mobile));
            // CPU0 has one left, and it is also permanently pinned.
            assert_eq!(d.step().unwrap().dispatch, Dispatch::Idle);
            tx.send(()).unwrap();
            assert!(d.wait_for_local_work(LONG));
            assert_eq!(d.step().unwrap().dispatch, done(mobile));
            finish_tx.send(()).unwrap();
        });
        rx.recv_timeout(LONG).unwrap();
        let mut d = scheduler.bind(cpu0).unwrap();
        assert_eq!(current_cpu().unwrap(), cpu0);
        assert!(wake.notify().unwrap());
        assert!(!wake.notify().unwrap());
        assert_eq!(d.step().unwrap().dispatch, done(pinned));
        finish_rx.recv_timeout(LONG).unwrap();
        worker.join().unwrap();
    });
    assert_eq!((STEAL_LIMIT, VICTIM_RESERVE), (1, 1));
}

#[test]
fn a_cpu_wakes_high_on_another_cpu_and_preempts_its_native_low_only() {
    let Some([cpu0, cpu1]) = two() else { return };
    let (mut table, a) = setup();
    let high = proc(&mut table, &a, Priority::High);
    let low = proc(&mut table, &a, Priority::Low);
    let sender = proc(&mut table, &a, Priority::Normal);
    let scheduler = MultiScheduler::new(table, vec![cpu0, cpu1]).unwrap();
    let high_wake = scheduler
        .attach_native(
            cpu0,
            high,
            true,
            LONG,
            vec![NativeOp::Block, NativeOp::Compute(nz(1))],
            ComputeProbe::default(),
        )
        .unwrap();
    let p = ComputeProbe::default();
    let n = 300_000_000;
    let low_task = scheduler
        .attach_native(
            cpu0,
            low,
            true,
            LONG,
            vec![NativeOp::Compute(nz(n))],
            p.clone(),
        )
        .unwrap();
    let (tx, rx) = mpsc::channel();
    let kill = proof(&a, LifecycleScope::Control(low, ControlCommand::Kill));
    thread::scope(|scope| {
        let progress = p.progress();
        let scheduler = &scheduler;
        let worker = scope.spawn(move || {
            let mut source = scheduler.bind(cpu1).unwrap();
            let check = scheduler.clone();
            source
                .attach_local(sender, move |_| {
                    assert_eq!(current_cpu().unwrap(), cpu1);
                    await_condition(|| progress.iterations() > 0);
                    assert!(matches!(check.control(&low_task, Some(&kill), ControlCommand::Kill, Instant::now()), Err(MultiError::Active(id)) if id == low));
                    assert!(high_wake.notify().unwrap());
                    assert_eq!(check.status(high).unwrap().0, ProcessState::Running);
                })
                .unwrap();
            tx.send(()).unwrap();
            assert_eq!(source.step().unwrap().dispatch, done(sender));
        });
        let mut target = scheduler.bind(cpu0).unwrap();
        assert_eq!(target.step().unwrap().dispatch, Dispatch::Blocked(high));
        rx.recv_timeout(LONG).unwrap();
        assert_eq!(
            target.step().unwrap().dispatch,
            Dispatch::PriorityPreempted(low)
        );
        assert_eq!(current_cpu().unwrap(), cpu0);
        assert!(p.iterations() < n);
        assert_eq!(target.step().unwrap().dispatch, done(high));
        assert_eq!(target.step().unwrap().dispatch, done(low));
        worker.join().unwrap();
    });
    assert_eq!(p.iterations(), n);
    assert_eq!(p.guard_drops(), 1);
}

#[test]
fn competing_workers_never_execute_a_continuation_twice() {
    let Some([cpu0, cpu1]) = two() else { return };
    let (mut table, a) = setup();
    let ids: Vec<_> = (0..48)
        .map(|_| proc(&mut table, &a, Priority::Normal))
        .collect();
    let scheduler = MultiScheduler::new(table, vec![cpu0, cpu1]).unwrap();
    let probes: Vec<_> = ids
        .iter()
        .map(|id| {
            let probe = ComputeProbe::default();
            scheduler
                .attach_native(
                    cpu0,
                    *id,
                    false,
                    LONG,
                    vec![
                        NativeOp::Compute(nz(8192)),
                        NativeOp::Yield,
                        NativeOp::Compute(nz(8192)),
                    ],
                    probe.clone(),
                )
                .unwrap();
            probe
        })
        .collect();
    let gate = Barrier::new(2);
    let all = thread::scope(|scope| {
        let workers: Vec<_> = [cpu0, cpu1]
            .into_iter()
            .map(|cpu| {
                let scheduler = &scheduler;
                let gate = &gate;
                scope.spawn(move || {
                    let mut d = scheduler.bind(cpu).unwrap();
                    // The thief claims once before the owner starts, then both race.
                    let mut steals = 0;
                    if cpu == cpu1 {
                        assert!(d.step().unwrap().stolen_from.is_some());
                        steals += 1;
                    }
                    gate.wait();
                    let mut exits = Vec::new();
                    loop {
                        let step = d.step().unwrap();
                        steals += usize::from(step.stolen_from.is_some());
                        match step.dispatch {
                            Dispatch::Idle => break,
                            Dispatch::Exited(id, TaskExit::Returned) => exits.push(id),
                            Dispatch::Yielded(_) => {}
                            other => panic!("unexpected {other:?}"),
                        }
                    }
                    (exits, steals)
                })
            })
            .collect();
        workers
            .into_iter()
            .map(|w| w.join().unwrap())
            .collect::<Vec<_>>()
    });
    assert!(all[1].1 >= 1);
    let finished: Vec<_> = all.into_iter().flat_map(|r| r.0).collect();
    assert_eq!(finished.len(), ids.len());
    assert_eq!(
        finished.into_iter().collect::<HashSet<_>>(),
        ids.into_iter().collect()
    );
    for p in probes {
        assert_eq!(p.iterations(), 16384);
        assert_eq!(p.guard_drops(), 2);
    }
}

#[test]
fn cpu_already_charged_before_steal_is_counted_toward_suspension_after_steal() {
    let Some([cpu0, cpu1]) = two() else { return };
    let (mut table, a, b) = ProcessTable::new_governed(IssuerId(nz(1)), LONG);
    let spawn = proof(&a, LifecycleScope::Spawn(domain()));
    let budget_cap = b.grant(
        GrantId(nz(3)),
        ControllerId(nz(9)),
        BudgetScope::SetAtSpawn(domain()),
    );
    let budget = Budget {
        cpu: Duration::from_millis(100),
        memory_bytes: 0,
        tool_calls: 0,
    };
    let mut journal = Vec::new();
    let mut new = |p| {
        table
            .spawn_budgeted_with_priority(
                Some(&spawn),
                domain(),
                limits(),
                Some(&budget_cap),
                budget,
                p,
                |e| {
                    journal.push(e);
                    Ok::<_, ()>(())
                },
            )
            .unwrap()
            .lifecycle
            .transition
            .process
            .id
    };
    let keeper = new(Priority::Low);
    let id = new(Priority::High);
    for id in [keeper, id] {
        start(&mut table, &a, id);
    }
    let scheduler = MultiScheduler::new(table, vec![cpu0, cpu1]).unwrap();
    let p = ComputeProbe::default();
    let task = scheduler
        .attach_native(
            cpu0,
            id,
            false,
            LONG,
            vec![NativeOp::Compute(nz(20_000_000)), NativeOp::Spin],
            p.clone(),
        )
        .unwrap();
    scheduler
        .attach_native(
            cpu0,
            keeper,
            true,
            LONG,
            vec![NativeOp::Compute(nz(1))],
            ComputeProbe::default(),
        )
        .unwrap();
    let (tx, rx) = mpsc::channel();
    thread::scope(|scope| {
        let s = &scheduler;
        let worker = scope.spawn(move || {
            let scheduler = s;
            let before: Duration = rx.recv_timeout(LONG).unwrap();
            let mut dest = scheduler.bind(cpu1).unwrap();
            let out = dest.step().unwrap();
            assert_eq!(current_cpu().unwrap(), cpu1);
            assert_eq!(out.stolen_from, Some(cpu0));
            assert_eq!(out.dispatch, Dispatch::Preempted(id));
            let out = if out.budget_event.is_some() { out } else { dest.step().unwrap() };
            let Some(BudgetEvent::CpuSuspended { process, limit, used }) = out.budget_event else { panic!("missing CPU suspension: {out:?}"); };
            assert_eq!((process, limit), (id, budget.cpu));
            assert!(used >= limit && used > before);
            let (state, status) = scheduler.status(id).unwrap();
            assert_eq!(state, ProcessState::Suspended);
            assert_eq!(status.unwrap().cpu_used, used);
            assert!(!task.notify().unwrap());
            let resume = proof(&a, LifecycleScope::Control(id, ControlCommand::Resume));
            assert!(matches!(scheduler.control(&task, Some(&resume), ControlCommand::Resume, Instant::now()), Err(MultiError::Table(TableError::CpuBudgetExhausted))));
            let kill = proof(&a, LifecycleScope::Control(id, ControlCommand::Kill));
            let saved = p.iterations();
            scheduler.control(&task, Some(&kill), ControlCommand::Kill, Instant::now()).unwrap();
            assert!(!task.notify().unwrap());
            assert!(matches!(dest.step().unwrap().dispatch, Dispatch::Detached(pid, report) if pid == id && report.state == StackState::RetainedLiveFrames));
            assert_eq!(p.iterations(), saved);
        });
        let mut source = scheduler.bind(cpu0).unwrap();
        assert_eq!(source.step().unwrap().dispatch, Dispatch::Yielded(id));
        let before = scheduler.status(id).unwrap().1.unwrap().cpu_used;
        assert!(before > Duration::ZERO && before < budget.cpu);
        tx.send(before).unwrap();
        worker.join().unwrap();
        assert_eq!(source.step().unwrap().dispatch, done(keeper));
    });
    assert_eq!(journal.len(), 2);
}

#[test]
fn stopping_discards_a_remote_wake_and_never_resumes_pinned_rust_frames() {
    let Some([cpu0, cpu1]) = two() else { return };
    let (mut table, a) = setup();
    let id = proc(&mut table, &a, Priority::High);
    let s = MultiScheduler::new(table, vec![cpu0, cpu1]).unwrap();
    let (wake_tx, wake_rx) = mpsc::channel();
    let (stop_tx, stop_rx) = mpsc::channel();
    thread::scope(|scope| {
        let s = &s;
        let worker = scope.spawn(move || {
            let mut target = s.bind(cpu0).unwrap();
            let wake = target.attach_local(id, |y| {
                y.block();
                panic!("Stopping must never reenter Rust user code");
            }).unwrap();
            assert_eq!(target.step().unwrap().dispatch, Dispatch::Blocked(id));
            wake_tx.send(wake).unwrap();
            stop_rx.recv_timeout(LONG).unwrap();
            assert!(matches!(target.step().unwrap().dispatch, Dispatch::Detached(pid, report) if pid == id && report.state == StackState::RetainedLiveFrames));
            assert_eq!(target.step().unwrap().dispatch, Dispatch::Idle);
        });
        let mut sender = s.bind(cpu1).unwrap();
        let task = wake_rx.recv_timeout(LONG).unwrap();
        assert!(task.notify().unwrap());
        let kill = proof(&a, LifecycleScope::Control(id, ControlCommand::Kill));
        s.control(&task, Some(&kill), ControlCommand::Kill, Instant::now())
            .unwrap();
        assert_eq!(s.status(id).unwrap().0, ProcessState::Stopping);
        assert!(!task.notify().unwrap());
        assert_eq!(sender.step().unwrap().dispatch, Dispatch::Idle);
        stop_tx.send(()).unwrap();
        worker.join().unwrap();
    });
}

#[test]
fn cross_cpu_high_wake_does_not_shorten_an_aged_low_slice() {
    let Some([cpu0, cpu1]) = two() else { return };
    let (mut table, a) = setup();
    let high = proc(&mut table, &a, Priority::High);
    let filler = proc(&mut table, &a, Priority::High);
    let low = proc(&mut table, &a, Priority::Low);
    let sender = proc(&mut table, &a, Priority::Normal);
    let s = MultiScheduler::new(table, vec![cpu0, cpu1]).unwrap();
    let wake = s
        .attach_native(
            cpu0,
            high,
            true,
            LONG,
            vec![NativeOp::Block, NativeOp::Compute(nz(1))],
            ComputeProbe::default(),
        )
        .unwrap();
    let mut ops = vec![NativeOp::Yield; northstar_os_scheduler::AGING_DISPATCHES as usize];
    ops.push(NativeOp::Compute(nz(1)));
    s.attach_native(cpu0, filler, true, LONG, ops, ComputeProbe::default())
        .unwrap();
    let p = ComputeProbe::default();
    s.attach_native(
        cpu0,
        low,
        true,
        Duration::from_millis(70),
        vec![NativeOp::Compute(nz(500_000_000))],
        p.clone(),
    )
    .unwrap();
    let (armed_tx, armed_rx) = mpsc::channel();
    let notification_published = Arc::new(AtomicBool::new(false));
    thread::scope(|scope| {
        let published = Arc::clone(&notification_published);
        let s = &s;
        let progress = p.progress();
        let worker = scope.spawn(move || {
            let mut d = s.bind(cpu1).unwrap();
            d.attach_local(sender, move |_| {
                armed_tx.send(()).unwrap();
                await_condition(|| progress.iterations() > 0);
                assert!(wake.notify().unwrap());
                published.store(true, Ordering::Release);
            })
            .unwrap();
            assert_eq!(d.step().unwrap().dispatch, done(sender));
        });
        let mut d = s.bind(cpu0).unwrap();
        assert_eq!(d.step().unwrap().dispatch, Dispatch::Blocked(high));
        // Low was already enqueued for the initial Block, so count that too.
        for _ in 1..northstar_os_scheduler::AGING_DISPATCHES {
            assert_eq!(d.step().unwrap().dispatch, Dispatch::Yielded(filler));
        }
        armed_rx.recv_timeout(LONG).unwrap();
        assert_eq!(d.step().unwrap().dispatch, Dispatch::Preempted(low));
        assert!(
            notification_published.load(Ordering::Acquire),
            "notification must arrive in the aged slice"
        );
        worker.join().unwrap();
        assert_eq!(d.step().unwrap().dispatch, Dispatch::Yielded(filler));
        assert_eq!(d.step().unwrap().dispatch, done(high));
        assert_eq!(d.step().unwrap().dispatch, done(filler));
        loop {
            let step = d.step().unwrap();
            if step.dispatch == done(low) {
                break;
            }
            assert_eq!(step.dispatch, Dispatch::Preempted(low));
        }
    });
    assert_eq!(p.guard_drops(), 1);
}
