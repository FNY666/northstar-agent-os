//! The negative tests of the quota accounting and budget gates (task 22).
//!
//! Every test is deterministic: the clock is a value the test sets, nothing sleeps,
//! and nothing retries. A refused call must be refused before the provider closure
//! runs; the tests count those closure runs to prove it.

use std::{
    cell::Cell,
    sync::{Arc, Mutex},
};

use northstar_os_core::{
    quota::{
        Allocation, CallSpec, ChildReport, Dimension, Effort, Failure, Ledger, NodeId, NodeKind,
        Outcome, Policy, Price, QuotaError, ReservationState, RunError, Settlement, Usage,
        WideningField,
    },
    revocation::{Clock, ManualClock},
};

const MODEL: &str = "model-a";

/// Five minor units per call, one minor unit per million input tokens, two per
/// million output tokens. Small numbers so every expected value is exact.
fn price() -> Price {
    Price {
        per_call_minor: 5,
        input_per_mtok_minor: 1_000_000,
        output_per_mtok_minor: 2_000_000,
    }
}

/// A clock the test can move backwards on purpose.
struct Rewind(Mutex<u64>);
impl Rewind {
    fn set(&self, millis: u64) {
        *self.0.lock().unwrap() = millis;
    }
}
impl Clock for Rewind {
    fn now_millis(&self) -> u64 {
        *self.0.lock().unwrap()
    }
}

fn ledger() -> (Ledger, Arc<ManualClock>) {
    let clock = Arc::new(ManualClock::new(0));
    let mut ledger = Ledger::new(clock.clone());
    ledger.add_price(MODEL, price());
    (ledger, clock)
}

fn policy() -> Policy {
    Policy {
        max_call_tokens: 1000,
        max_context_tokens: 800,
        max_output_tokens: 200,
        max_call_money_minor: 10_000,
        max_effort: Effort::High,
        max_identical_calls: 3,
        wall_millis: 60_000,
    }
}

fn account_budget() -> Allocation {
    Allocation {
        tokens: 10_000,
        money_minor: 1_000_000,
        steps: 100,
    }
}

fn task_budget() -> Allocation {
    Allocation {
        tokens: 2_000,
        money_minor: 50_000,
        steps: 20,
    }
}

/// An account with the standard budget, and one task inside it.
fn task() -> (Ledger, Arc<ManualClock>, NodeId) {
    let (mut ledger, clock) = ledger();
    let account = ledger.add_account(account_budget(), policy()).unwrap();
    let task = ledger.open_task(account, task_budget(), policy()).unwrap();
    (ledger, clock, task)
}

/// A sub-agent allocation with room for a few calls, and the given tokens.
fn sub(tokens: u64) -> Allocation {
    Allocation {
        tokens,
        money_minor: 5_000,
        steps: 5,
    }
}

fn call(input: u64, output: u64, params: &[u8]) -> CallSpec<'_> {
    CallSpec {
        model: MODEL,
        input_tokens: input,
        max_output_tokens: output,
        effort: Effort::Low,
        params,
    }
}

fn used(ledger: &Ledger, node: NodeId) -> Allocation {
    ledger.report(node).unwrap().used
}

fn reserve_and_settle(
    ledger: &mut Ledger,
    node: NodeId,
    spec: CallSpec<'_>,
    actual: Usage,
) -> Settlement {
    let admission = ledger.reserve(node, &spec).unwrap();
    ledger
        .settle(admission.reservation, Outcome::Completed(actual))
        .unwrap()
}

// ---------------------------------------------------------------------------
// Baseline: the gate admits what is within budget and settles to actual usage.
// ---------------------------------------------------------------------------

#[test]
fn an_admitted_call_is_reserved_then_settled_to_the_actual_usage() {
    let (mut ledger, _clock, task) = task();
    let admission = ledger.reserve(task, &call(100, 50, b"a")).unwrap();
    assert_eq!(admission.max_output_tokens, 50);
    assert_eq!(admission.effort, Effort::Low);
    let held = ledger.report(task).unwrap();
    assert_eq!(held.reserved_tokens, 150);
    assert_eq!(held.reserved_money_minor, 5 + 100 + 100);
    assert_eq!(held.open_reservations, 1);

    let settled = ledger
        .settle(
            admission.reservation,
            Outcome::Completed(Usage {
                input_tokens: 100,
                output_tokens: 30,
            }),
        )
        .unwrap();
    assert_eq!(settled.charged_tokens, 130);
    assert_eq!(settled.charged_money_minor, 5 + 100 + 60);
    assert_eq!(settled.refunded_tokens, 20);
    assert_eq!(settled.refunded_money_minor, 40);
    let after = ledger.report(task).unwrap();
    assert_eq!(after.used.tokens, 130);
    assert_eq!(after.used.money_minor, 165);
    assert_eq!(after.reserved_tokens, 0);
    assert_eq!(after.open_reservations, 0);
}

#[test]
fn a_call_at_exactly_every_per_call_cap_is_admitted() {
    let (mut ledger, _clock) = ledger();
    let account = ledger.add_account(account_budget(), policy()).unwrap();
    let exact = Policy {
        max_call_money_minor: 5 + 800 + 400,
        ..policy()
    };
    let task = ledger.open_task(account, task_budget(), exact).unwrap();
    // 800 input (the context cap), 200 output (the max_tokens cap), 1000 total
    // (the per-call token cap), and exactly the per-call money cap.
    assert!(ledger.reserve(task, &call(800, 200, b"edge")).is_ok());
}

#[test]
fn a_task_can_use_its_whole_allocation_and_no_more() {
    let (mut ledger, _clock) = ledger();
    let account = ledger.add_account(account_budget(), policy()).unwrap();
    let small = Allocation {
        tokens: 300,
        ..task_budget()
    };
    let task = ledger.open_task(account, small, policy()).unwrap();
    reserve_and_settle(
        &mut ledger,
        task,
        call(100, 200, b"first"),
        Usage {
            input_tokens: 100,
            output_tokens: 200,
        },
    );
    assert_eq!(used(&ledger, task).tokens, 300);
    assert_eq!(
        ledger.reserve(task, &call(1, 0, b"one-more")),
        Err(QuotaError::BudgetExhausted {
            dimension: Dimension::Tokens
        })
    );
}

#[test]
fn unused_allocation_returns_to_the_parent_when_a_child_closes() {
    let (mut ledger, _clock, task) = task();
    let child = ledger
        .spawn_sub_agent(
            task,
            Allocation {
                tokens: 500,
                money_minor: 5_000,
                steps: 5,
            },
            policy(),
        )
        .unwrap();
    reserve_and_settle(
        &mut ledger,
        child,
        call(30, 70, b"c"),
        Usage {
            input_tokens: 30,
            output_tokens: 10,
        },
    );
    let report = ledger.close(child).unwrap();
    assert_eq!(report.used.tokens, 40);
    // The task held 2000, gave 500 to the child, and the child used 40. The rest is back.
    assert_eq!(ledger.available_to(task).unwrap().tokens, 2_000 - 40);
}

// ---------------------------------------------------------------------------
// Cost-DoS: many small calls cannot drain more than the budget allows.
// ---------------------------------------------------------------------------

#[test]
fn many_small_calls_drain_the_task_and_the_next_one_is_refused_before_execution() {
    let (mut ledger, _clock) = ledger();
    let wide = Allocation {
        steps: 1_000,
        ..account_budget()
    };
    let account = ledger.add_account(wide, policy()).unwrap();
    let thin = Allocation {
        money_minor: 1_000,
        steps: 1_000,
        ..task_budget()
    };
    let task = ledger.open_task(account, thin, policy()).unwrap();
    let ran = Cell::new(0u32);
    let params: Vec<Vec<u8>> = (0..100u32).map(|i| i.to_be_bytes().to_vec()).collect();
    let mut refused = None;
    for (i, p) in params.iter().enumerate() {
        let spec = call(10, 0, p);
        match ledger.run(task, &spec, |_| {
            ran.set(ran.get() + 1);
            Ok(Usage {
                input_tokens: 10,
                output_tokens: 0,
            })
        }) {
            Ok(_) => {}
            Err(RunError::Refused(error)) => {
                refused = Some((i, error));
                break;
            }
            other => panic!("unexpected {other:?}"),
        }
    }
    // Each call costs 5 + 10 = 15 minor units. 1000 / 15 = 66 calls fit, 990 minor spent.
    assert_eq!(
        refused,
        Some((
            66,
            QuotaError::BudgetExhausted {
                dimension: Dimension::MoneyMinor
            }
        ))
    );
    assert_eq!(ran.get(), 66, "the 67th provider call must never run");
    assert_eq!(used(&ledger, task).money_minor, 990);
}

#[test]
fn the_fixed_per_call_charge_makes_tiny_calls_cost_money() {
    let (mut ledger, _clock) = ledger();
    let account = ledger.add_account(account_budget(), policy()).unwrap();
    let tiny = Allocation {
        money_minor: 50,
        ..task_budget()
    };
    let task = ledger.open_task(account, tiny, policy()).unwrap();
    let mut admitted = 0;
    for i in 0..20u32 {
        let p = i.to_be_bytes();
        if ledger
            .run(task, &call(0, 0, &p), |_| Ok(Usage::default()))
            .is_ok()
        {
            admitted += 1;
        }
    }
    // Zero tokens still cost the 5 minor-unit fixed charge: exactly 50 / 5 = 10 calls.
    assert_eq!(admitted, 10);
}

#[test]
fn the_per_user_budget_bounds_all_tasks_of_that_user_together() {
    let (mut ledger, _clock) = ledger();
    let account = ledger
        .add_account(
            Allocation {
                tokens: 1_000,
                ..account_budget()
            },
            policy(),
        )
        .unwrap();
    let a = ledger
        .open_task(
            account,
            Allocation {
                tokens: 800,
                ..task_budget()
            },
            policy(),
        )
        .unwrap();
    // Each task alone is under the user cap, but together they are not.
    assert_eq!(
        ledger.open_task(
            account,
            Allocation {
                tokens: 300,
                ..task_budget()
            },
            policy()
        ),
        Err(QuotaError::Widening {
            field: WideningField::Tokens
        })
    );
    reserve_and_settle(
        &mut ledger,
        a,
        call(400, 100, b"a"),
        Usage {
            input_tokens: 400,
            output_tokens: 100,
        },
    );
    ledger.close(a).unwrap();
    assert_eq!(used(&ledger, account).tokens, 500);
    assert!(ledger
        .open_task(
            account,
            Allocation {
                tokens: 500,
                ..task_budget()
            },
            policy()
        )
        .is_ok());
    assert_eq!(
        ledger.open_task(
            account,
            Allocation {
                tokens: 1,
                ..task_budget()
            },
            policy()
        ),
        Err(QuotaError::Widening {
            field: WideningField::Tokens
        })
    );
}

// ---------------------------------------------------------------------------
// Per-call caps are enforced at the gate and refuse before the provider runs.
// ---------------------------------------------------------------------------

#[test]
fn a_request_above_the_output_cap_is_refused_before_execution() {
    let (mut ledger, _clock, task) = task();
    let ran = Cell::new(false);
    let result = ledger.run(task, &call(10, 201, b"big"), |_| {
        ran.set(true);
        Ok(Usage::default())
    });
    assert_eq!(
        result,
        Err(RunError::Refused(QuotaError::OutputLimit {
            requested: 201,
            limit: 200
        }))
    );
    assert!(!ran.get());
    assert_eq!(ledger.report(task).unwrap().open_reservations, 0);
}

#[test]
fn a_request_above_the_reasoning_effort_cap_is_refused_before_execution() {
    let (mut ledger, _clock) = ledger();
    let account = ledger.add_account(account_budget(), policy()).unwrap();
    let capped = Policy {
        max_effort: Effort::Medium,
        ..policy()
    };
    let task = ledger.open_task(account, task_budget(), capped).unwrap();
    let spec = CallSpec {
        effort: Effort::High,
        ..call(10, 10, b"x")
    };
    assert_eq!(
        ledger.reserve(task, &spec),
        Err(QuotaError::EffortLimit {
            requested: Effort::High,
            limit: Effort::Medium
        })
    );
    let at_cap = CallSpec {
        effort: Effort::Medium,
        ..call(10, 10, b"x")
    };
    assert!(ledger.reserve(task, &at_cap).is_ok());
}

#[test]
fn a_request_above_the_context_cap_is_refused_before_execution() {
    let (mut ledger, _clock, task) = task();
    assert_eq!(
        ledger.reserve(task, &call(801, 0, b"ctx")),
        Err(QuotaError::ContextLimit {
            requested: 801,
            limit: 800
        })
    );
}

#[test]
fn a_call_above_the_per_call_money_cap_is_refused() {
    let (mut ledger, _clock) = ledger();
    let account = ledger.add_account(account_budget(), policy()).unwrap();
    let capped = Policy {
        max_call_money_minor: 100,
        ..policy()
    };
    let task = ledger.open_task(account, task_budget(), capped).unwrap();
    // 5 + 100 input = 105 minor units, one more than the cap.
    assert_eq!(
        ledger.reserve(task, &call(100, 0, b"m")),
        Err(QuotaError::CallMoneyLimit {
            requested: 105,
            limit: 100
        })
    );
}

#[test]
fn a_call_above_the_per_call_token_cap_is_refused() {
    let (mut ledger, _clock) = ledger();
    let account = ledger.add_account(account_budget(), policy()).unwrap();
    let capped = Policy {
        max_call_tokens: 500,
        ..policy()
    };
    let task = ledger.open_task(account, task_budget(), capped).unwrap();
    // Each part is under its own cap (400 <= 800 context, 200 <= 200 output), but the total is 600.
    assert_eq!(
        ledger.reserve(task, &call(400, 200, b"t")),
        Err(QuotaError::CallTokenLimit {
            requested: 600,
            limit: 500
        })
    );
}

#[test]
fn a_model_without_a_price_is_refused() {
    let (mut ledger, _clock, task) = task();
    let spec = CallSpec {
        model: "unpriced",
        ..call(1, 1, b"u")
    };
    assert_eq!(ledger.reserve(task, &spec), Err(QuotaError::UnknownModel));
}

// ---------------------------------------------------------------------------
// Tool-call loops, step limits and context inflation.
// ---------------------------------------------------------------------------

#[test]
fn identical_parameters_are_refused_after_the_repeat_limit() {
    let (mut ledger, _clock, task) = task();
    let ran = Cell::new(0u32);
    for _ in 0..3 {
        ledger
            .run(task, &call(10, 10, b"same-tool-call"), |_| {
                ran.set(ran.get() + 1);
                Ok(Usage {
                    input_tokens: 10,
                    output_tokens: 10,
                })
            })
            .unwrap();
    }
    assert_eq!(
        ledger.run(task, &call(10, 10, b"same-tool-call"), |_| {
            ran.set(ran.get() + 1);
            Ok(Usage::default())
        }),
        Err(RunError::Refused(QuotaError::IdenticalCallLimit {
            limit: 3
        }))
    );
    assert_eq!(ran.get(), 3, "the looping fourth call must never run");
}

#[test]
fn different_parameters_are_not_counted_as_identical() {
    let (mut ledger, _clock, _task) = task();
    let thin = Allocation {
        steps: 10,
        ..task_budget()
    };
    let account = ledger.add_account(account_budget(), policy()).unwrap();
    let task = ledger.open_task(account, thin, policy()).unwrap();
    for i in 0..10u32 {
        let p = i.to_be_bytes();
        let admission = ledger
            .reserve(task, &call(1, 0, &p))
            .unwrap_or_else(|e| panic!("call {i} refused: {e:?}"));
        ledger
            .settle(admission.reservation, Outcome::NotExecuted)
            .unwrap();
    }
}

#[test]
fn the_step_limit_refuses_the_call_after_the_last_step() {
    let (mut ledger, _clock) = ledger();
    let account = ledger.add_account(account_budget(), policy()).unwrap();
    let two = Allocation {
        steps: 2,
        ..task_budget()
    };
    let task = ledger.open_task(account, two, policy()).unwrap();
    assert!(ledger
        .run(task, &call(1, 0, b"s1"), |_| Ok(Usage::default()))
        .is_ok());
    assert!(ledger
        .run(task, &call(1, 0, b"s2"), |_| Ok(Usage::default()))
        .is_ok());
    assert_eq!(
        ledger.run(task, &call(1, 0, b"s3"), |_| Ok(Usage::default())),
        Err(RunError::Refused(QuotaError::StepLimit { limit: 2 }))
    );
}

#[test]
fn a_sub_agent_cannot_reset_the_repeat_limit_by_spawning() {
    let (mut ledger, _clock, task) = task();
    for _ in 0..3 {
        ledger
            .run(task, &call(1, 0, b"loop"), |_| Ok(Usage::default()))
            .unwrap();
    }
    let child = ledger
        .spawn_sub_agent(
            task,
            Allocation {
                tokens: 500,
                money_minor: 5_000,
                steps: 5,
            },
            policy(),
        )
        .unwrap();
    // The task has already made three identical calls, so the child's one is the fourth.
    assert_eq!(
        ledger.reserve(child, &call(1, 0, b"loop")),
        Err(QuotaError::IdenticalCallLimit { limit: 3 })
    );
    // A different call from the child is fine.
    assert!(ledger.reserve(child, &call(1, 0, b"other")).is_ok());
}

#[test]
fn growing_context_is_refused_at_the_context_cap_before_the_budget_runs_out() {
    let (mut ledger, _clock) = ledger();
    let big_account = Allocation {
        tokens: 100_000,
        money_minor: 100_000,
        steps: 100,
    };
    let account = ledger.add_account(big_account, policy()).unwrap();
    let roomy = Allocation {
        tokens: 100_000,
        money_minor: 100_000,
        steps: 50,
    };
    let task = ledger.open_task(account, roomy, policy()).unwrap();
    let ran = Cell::new(0u32);
    let mut context = 100u64;
    let mut refused = None;
    for step in 0..50u32 {
        let p = step.to_be_bytes();
        let spec = call(context, 100, &p);
        match ledger.run(task, &spec, |_| {
            ran.set(ran.get() + 1);
            Ok(Usage {
                input_tokens: context,
                output_tokens: 100,
            })
        }) {
            Ok(_) => context += 150, // Each step appends the last output and a tool result.
            Err(RunError::Refused(error)) => {
                refused = Some((step, error));
                break;
            }
            other => panic!("unexpected {other:?}"),
        }
    }
    // Contexts 100, 250, 400, 550, 700 run. The sixth, 850, is refused.
    assert_eq!(
        refused,
        Some((
            5,
            QuotaError::ContextLimit {
                requested: 850,
                limit: 800
            }
        ))
    );
    assert_eq!(ran.get(), 5);
    assert!(used(&ledger, task).tokens <= 100_000);
}

// ---------------------------------------------------------------------------
// Wall clock and clock regressions.
// ---------------------------------------------------------------------------

#[test]
fn the_wall_clock_refuses_calls_from_the_deadline_onward() {
    let (mut ledger, clock) = ledger();
    let account = ledger.add_account(account_budget(), policy()).unwrap();
    let short = Policy {
        wall_millis: 1_000,
        ..policy()
    };
    let task = ledger.open_task(account, task_budget(), short).unwrap();
    clock.advance(999);
    assert!(ledger.reserve(task, &call(1, 0, b"in-time")).is_ok());
    clock.advance(1);
    assert_eq!(
        ledger.reserve(task, &call(1, 0, b"late")),
        Err(QuotaError::DeadlineExceeded {
            deadline_millis: 1_000,
            now_millis: 1_000
        })
    );
}

#[test]
fn a_child_cannot_outlive_its_parent_deadline() {
    let (mut ledger, clock) = ledger();
    let account = ledger.add_account(account_budget(), policy()).unwrap();
    let short = Policy {
        wall_millis: 1_000,
        ..policy()
    };
    let task = ledger.open_task(account, task_budget(), short).unwrap();
    clock.advance(500);
    let longer = Policy {
        wall_millis: 600,
        ..policy()
    };
    assert_eq!(
        ledger.spawn_sub_agent(task, sub(100), longer),
        Err(QuotaError::Widening {
            field: WideningField::WallClock
        })
    );
    // Ending exactly at the parent's deadline is allowed.
    let exact = Policy {
        wall_millis: 500,
        ..policy()
    };
    assert!(ledger.spawn_sub_agent(task, sub(100), exact).is_ok());
}

#[test]
fn a_clock_going_backwards_poisons_the_ledger_and_refuses_everything() {
    let clock = Arc::new(Rewind(Mutex::new(5_000)));
    let mut ledger = Ledger::new(clock.clone());
    ledger.add_price(MODEL, price());
    let account = ledger.add_account(account_budget(), policy()).unwrap();
    let task = ledger.open_task(account, task_budget(), policy()).unwrap();
    let admission = ledger.reserve(task, &call(10, 10, b"before")).unwrap();

    clock.set(4_000);
    assert_eq!(
        ledger.reserve(task, &call(10, 10, b"after")),
        Err(QuotaError::ClockRegressed {
            last_millis: 5_000,
            now_millis: 4_000
        })
    );
    // Poisoned: even the clock recovering does not reopen the ledger.
    clock.set(9_000);
    assert_eq!(
        ledger.reserve(task, &call(1, 1, b"more")),
        Err(QuotaError::Poisoned)
    );
    assert_eq!(
        ledger.settle(admission.reservation, Outcome::NotExecuted),
        Err(QuotaError::Poisoned)
    );
    assert_eq!(ledger.close(task), Err(QuotaError::Poisoned));
    assert_eq!(
        ledger.open_task(account, task_budget(), policy()),
        Err(QuotaError::Poisoned)
    );
}

// ---------------------------------------------------------------------------
// Reservation lifecycle: leaks, failures, double settle, refund after settle.
// ---------------------------------------------------------------------------

#[test]
fn a_provider_failure_before_execution_releases_the_reservation() {
    let (mut ledger, _clock, task) = task();
    let result = ledger.run(task, &call(100, 50, b"fail"), |_| Err(Failure::NotExecuted));
    assert_eq!(result, Err(RunError::Failed(Failure::NotExecuted)));
    let report = ledger.report(task).unwrap();
    assert_eq!(report.reserved_tokens, 0);
    assert_eq!(report.reserved_money_minor, 0);
    assert_eq!(report.open_reservations, 0);
    assert_eq!(report.used.tokens, 0);
    assert_eq!(report.used.money_minor, 0);
}

#[test]
fn an_unknown_outcome_charges_the_full_reservation() {
    let (mut ledger, _clock, task) = task();
    let result = ledger.run(task, &call(100, 50, b"unknown"), |_| {
        Err(Failure::UnknownUsage)
    });
    assert_eq!(result, Err(RunError::Failed(Failure::UnknownUsage)));
    let report = ledger.report(task).unwrap();
    assert_eq!(report.used.tokens, 150, "the worst case is what is charged");
    assert_eq!(report.used.money_minor, 5 + 100 + 100);
    assert_eq!(report.reserved_tokens, 0);
}

#[test]
fn an_open_reservation_blocks_closing_the_task() {
    let (mut ledger, _clock, task) = task();
    let admission = ledger.reserve(task, &call(10, 10, b"leak")).unwrap();
    assert_eq!(
        ledger.close(task),
        Err(QuotaError::OpenReservations { count: 1 })
    );
    ledger
        .settle(admission.reservation, Outcome::NotExecuted)
        .unwrap();
    assert!(ledger.close(task).is_ok());
}

#[test]
fn an_open_child_blocks_closing_its_parent() {
    let (mut ledger, _clock, task) = task();
    let child = ledger.spawn_sub_agent(task, sub(10), policy()).unwrap();
    assert_eq!(
        ledger.close(task),
        Err(QuotaError::OpenChildren { count: 1 })
    );
    assert!(ledger.close(child).is_ok());
    assert!(ledger.close(task).is_ok());
}

#[test]
fn double_settle_is_refused_and_is_not_charged_twice() {
    let (mut ledger, _clock, task) = task();
    let admission = ledger.reserve(task, &call(100, 50, b"twice")).unwrap();
    let actual = Usage {
        input_tokens: 100,
        output_tokens: 10,
    };
    ledger
        .settle(admission.reservation, Outcome::Completed(actual))
        .unwrap();
    assert_eq!(
        ledger.settle(admission.reservation, Outcome::Completed(actual)),
        Err(QuotaError::NotOpen {
            state: ReservationState::Settled
        })
    );
    assert_eq!(used(&ledger, task).tokens, 110);
}

#[test]
fn refund_after_settle_is_refused() {
    let (mut ledger, _clock, task) = task();
    let admission = ledger.reserve(task, &call(100, 50, b"refund")).unwrap();
    ledger
        .settle(
            admission.reservation,
            Outcome::Completed(Usage {
                input_tokens: 100,
                output_tokens: 50,
            }),
        )
        .unwrap();
    assert_eq!(
        ledger.settle(admission.reservation, Outcome::NotExecuted),
        Err(QuotaError::NotOpen {
            state: ReservationState::Settled
        })
    );
    assert_eq!(
        used(&ledger, task).tokens,
        150,
        "no refund after settlement"
    );
}

#[test]
fn settle_after_release_is_refused() {
    let (mut ledger, _clock, task) = task();
    let admission = ledger.reserve(task, &call(100, 50, b"cancelled")).unwrap();
    ledger
        .settle(admission.reservation, Outcome::NotExecuted)
        .unwrap();
    assert_eq!(
        ledger.settle(
            admission.reservation,
            Outcome::Completed(Usage {
                input_tokens: 100,
                output_tokens: 50
            })
        ),
        Err(QuotaError::NotOpen {
            state: ReservationState::Released
        })
    );
    assert_eq!(used(&ledger, task).tokens, 0);
}

#[test]
fn an_overrun_is_refused_charged_at_the_reservation_and_taints_the_task() {
    let (mut ledger, _clock, task) = task();
    let admission = ledger.reserve(task, &call(100, 50, b"overrun")).unwrap();
    let result = ledger.settle(
        admission.reservation,
        Outcome::Completed(Usage {
            input_tokens: 100,
            output_tokens: 51,
        }),
    );
    assert_eq!(
        result,
        Err(QuotaError::Overrun {
            reserved: Usage {
                input_tokens: 100,
                output_tokens: 50
            },
            actual: Usage {
                input_tokens: 100,
                output_tokens: 51
            }
        })
    );
    assert_eq!(used(&ledger, task).tokens, 150);
    assert_eq!(
        ledger.reserve(task, &call(1, 1, b"after-overrun")),
        Err(QuotaError::Tainted)
    );
    assert!(ledger.close(task).is_ok(), "a tainted task can still close");
}

#[test]
fn an_understated_input_estimate_is_an_overrun() {
    let (mut ledger, _clock, task) = task();
    let admission = ledger.reserve(task, &call(100, 50, b"input")).unwrap();
    assert!(matches!(
        ledger.settle(
            admission.reservation,
            Outcome::Completed(Usage {
                input_tokens: 101,
                output_tokens: 0
            })
        ),
        Err(QuotaError::Overrun { .. })
    ));
}

#[test]
fn a_child_overrun_taints_its_task() {
    let (mut ledger, _clock, task) = task();
    let child = ledger
        .spawn_sub_agent(
            task,
            Allocation {
                tokens: 500,
                money_minor: 5_000,
                steps: 5,
            },
            policy(),
        )
        .unwrap();
    let admission = ledger.reserve(child, &call(10, 10, b"child")).unwrap();
    assert!(ledger
        .settle(
            admission.reservation,
            Outcome::Completed(Usage {
                input_tokens: 10,
                output_tokens: 11
            })
        )
        .is_err());
    assert_eq!(
        ledger.reserve(task, &call(1, 1, b"sibling")),
        Err(QuotaError::Tainted)
    );
}

// ---------------------------------------------------------------------------
// Sub-agent inheritance: attenuation only, a 90% stop, and a report.
// ---------------------------------------------------------------------------

#[test]
fn a_child_budget_larger_than_the_parent_remaining_is_refused() {
    let (mut ledger, _clock, task) = task();
    // The task holds 2000 tokens, 50000 money and 20 steps.
    assert_eq!(
        ledger.spawn_sub_agent(task, sub(2_001), policy()),
        Err(QuotaError::Widening {
            field: WideningField::Tokens
        })
    );
    assert_eq!(
        ledger.spawn_sub_agent(
            task,
            Allocation {
                money_minor: 50_001,
                ..Allocation::default()
            },
            policy()
        ),
        Err(QuotaError::Widening {
            field: WideningField::MoneyMinor
        })
    );
    assert_eq!(
        ledger.spawn_sub_agent(
            task,
            Allocation {
                steps: 21,
                ..Allocation::default()
            },
            policy()
        ),
        Err(QuotaError::Widening {
            field: WideningField::Steps
        })
    );
    // Equal to the remainder is accepted. The child is still a subset of what the parent holds.
    assert!(ledger.spawn_sub_agent(task, sub(2_000), policy()).is_ok());
}

#[test]
fn a_child_stops_at_ninety_percent_of_its_budget_and_reports() {
    let (mut ledger, _clock, task) = task();
    let child = ledger
        .spawn_sub_agent(
            task,
            Allocation {
                tokens: 100,
                money_minor: 20_000,
                steps: 10,
            },
            policy(),
        )
        .unwrap();
    for i in 0..3u32 {
        let p = i.to_be_bytes();
        reserve_and_settle(
            &mut ledger,
            child,
            call(30, 0, &p),
            Usage {
                input_tokens: 30,
                output_tokens: 0,
            },
        );
    }
    assert_eq!(used(&ledger, child).tokens, 90, "90 of 100 is the ceiling");
    let p = 3u32.to_be_bytes();
    let refusal = ledger.reserve(child, &call(30, 0, &p));
    assert_eq!(
        refusal,
        Err(QuotaError::SoftLimitReached(ChildReport {
            kind: NodeKind::SubAgent,
            cap: Allocation {
                tokens: 100,
                money_minor: 20_000,
                steps: 10
            },
            used: Allocation {
                tokens: 90,
                money_minor: 3 * 35,
                steps: 3
            },
            reserved_tokens: 0,
            reserved_money_minor: 0,
            open_reservations: 0,
        }))
    );
    // The stop is a refusal, not a silent cap. The child can still close and return the rest.
    let report = ledger.close(child).unwrap();
    assert_eq!(report.used.tokens, 90);
}

#[test]
fn a_child_cannot_use_the_last_ten_percent_of_its_budget() {
    let (mut ledger, _clock, task) = task();
    let child = ledger
        .spawn_sub_agent(
            task,
            Allocation {
                tokens: 100,
                money_minor: 20_000,
                steps: 10,
            },
            policy(),
        )
        .unwrap();
    // 91 of 100 is over the 90% ceiling, even though it is within the full allocation.
    assert_eq!(
        ledger.reserve(child, &call(91, 0, b"over-ceiling")),
        Err(QuotaError::SoftLimitReached(ChildReport {
            kind: NodeKind::SubAgent,
            cap: Allocation {
                tokens: 100,
                money_minor: 20_000,
                steps: 10
            },
            used: Allocation::default(),
            reserved_tokens: 0,
            reserved_money_minor: 0,
            open_reservations: 0,
        }))
    );
    // Exactly 90 is at the ceiling and is admitted.
    assert!(ledger.reserve(child, &call(90, 0, b"at-ceiling")).is_ok());
}

#[test]
fn a_child_never_exceeds_the_parent_across_repeated_spawns() {
    let (mut ledger, _clock, task) = task();
    let a = ledger.spawn_sub_agent(task, sub(1_200), policy()).unwrap();
    // 800 of the 2000 remain, so a second 1200 is refused.
    assert_eq!(
        ledger.spawn_sub_agent(task, sub(1_200), policy()),
        Err(QuotaError::Widening {
            field: WideningField::Tokens
        })
    );
    let b = ledger.spawn_sub_agent(task, sub(800), policy()).unwrap();
    // Both children together hold exactly the parent's 2000. Nothing is left for the parent.
    assert_eq!(ledger.available_to(task).unwrap().tokens, 0);
    assert_eq!(
        ledger.reserve(task, &call(1, 0, b"parent")),
        Err(QuotaError::BudgetExhausted {
            dimension: Dimension::Tokens
        })
    );
    // Each child spends at most its own allocation, and the parent's total never exceeds 2000.
    // A sub-agent stops at 90% of its allocation: a's ceiling is 1080 of 1200, b's is 720 of 800.
    reserve_and_settle(
        &mut ledger,
        a,
        call(500, 0, b"a1"),
        Usage {
            input_tokens: 500,
            output_tokens: 0,
        },
    );
    reserve_and_settle(
        &mut ledger,
        a,
        call(580, 0, b"a2"),
        Usage {
            input_tokens: 580,
            output_tokens: 0,
        },
    );
    reserve_and_settle(
        &mut ledger,
        b,
        call(700, 0, b"b1"),
        Usage {
            input_tokens: 700,
            output_tokens: 0,
        },
    );
    ledger.close(a).unwrap();
    ledger.close(b).unwrap();
    assert_eq!(used(&ledger, task).tokens, 1_780);
    assert!(used(&ledger, task).tokens <= 2_000);
}

#[test]
fn a_child_holds_its_allocation_away_from_the_parent_until_it_closes() {
    let (mut ledger, _clock, task) = task();
    let child = ledger.spawn_sub_agent(task, sub(1_800), policy()).unwrap();
    assert_eq!(
        ledger.reserve(task, &call(300, 0, b"parent")),
        Err(QuotaError::BudgetExhausted {
            dimension: Dimension::Tokens
        })
    );
    ledger.close(child).unwrap();
    assert!(ledger.reserve(task, &call(300, 0, b"parent")).is_ok());
}

#[test]
fn a_child_cannot_widen_its_per_call_caps() {
    let (mut ledger, _clock, task) = task();
    let wider_output = Policy {
        max_output_tokens: 201,
        ..policy()
    };
    assert_eq!(
        ledger.spawn_sub_agent(task, sub(100), wider_output),
        Err(QuotaError::Widening {
            field: WideningField::MaxOutputTokens
        })
    );
    let narrower = Policy {
        max_effort: Effort::Medium,
        ..policy()
    };
    let (mut other, _c) = self::ledger();
    let other_account = other.add_account(account_budget(), policy()).unwrap();
    let other_task = other
        .open_task(other_account, task_budget(), narrower)
        .unwrap();
    assert_eq!(
        other.spawn_sub_agent(other_task, sub(100), policy()),
        Err(QuotaError::Widening {
            field: WideningField::MaxEffort
        })
    );
    // The same caps, or tighter ones, are accepted.
    assert!(ledger
        .spawn_sub_agent(
            task,
            sub(100),
            Policy {
                max_output_tokens: 100,
                ..policy()
            }
        )
        .is_ok());
}

#[test]
fn a_child_can_only_be_opened_under_a_live_parent() {
    let (mut ledger, _clock, task) = task();
    let child = ledger.spawn_sub_agent(task, sub(10), policy()).unwrap();
    ledger.close(child).unwrap();
    assert_eq!(ledger.close(child), Err(QuotaError::Closed));
    assert_eq!(
        ledger.reserve(child, &call(1, 0, b"closed")),
        Err(QuotaError::Closed)
    );
    ledger.close(task).unwrap();
    assert_eq!(
        ledger.spawn_sub_agent(task, sub(10), policy()),
        Err(QuotaError::Closed)
    );
}

#[test]
fn only_tasks_and_sub_agents_make_calls_and_the_tree_has_a_fixed_shape() {
    let (mut ledger, _clock) = ledger();
    let account = ledger.add_account(account_budget(), policy()).unwrap();
    assert_eq!(
        ledger.reserve(account, &call(1, 0, b"on-account")),
        Err(QuotaError::WrongNode)
    );
    assert_eq!(
        ledger.spawn_sub_agent(account, sub(10), policy()),
        Err(QuotaError::WrongNode)
    );
    let task = ledger.open_task(account, task_budget(), policy()).unwrap();
    assert_eq!(
        ledger.open_task(task, task_budget(), policy()),
        Err(QuotaError::WrongNode)
    );
}

// ---------------------------------------------------------------------------
// Arithmetic and rounding.
// ---------------------------------------------------------------------------

#[test]
fn money_overflow_in_the_price_is_refused_not_wrapped() {
    let clock = Arc::new(ManualClock::new(0));
    let mut ledger = Ledger::new(clock);
    ledger.add_price(
        MODEL,
        Price {
            per_call_minor: 0,
            input_per_mtok_minor: u64::MAX,
            output_per_mtok_minor: 0,
        },
    );
    let max = Allocation {
        tokens: u64::MAX,
        money_minor: u64::MAX,
        steps: u64::MAX,
    };
    let everything = Policy {
        max_call_tokens: u64::MAX,
        max_context_tokens: u64::MAX,
        max_output_tokens: u64::MAX,
        max_call_money_minor: u64::MAX,
        max_effort: Effort::High,
        max_identical_calls: u64::MAX,
        wall_millis: u64::MAX / 2,
    };
    let account = ledger.add_account(max, everything).unwrap();
    let task = ledger.open_task(account, max, everything).unwrap();
    assert_eq!(
        ledger.reserve(task, &call(u64::MAX, 0, b"huge")),
        Err(QuotaError::Arithmetic)
    );
    let report = ledger.report(task).unwrap();
    assert_eq!(report.used.steps, 0, "nothing is admitted on overflow");
    assert_eq!(report.open_reservations, 0);
}

#[test]
fn a_fraction_of_a_minor_unit_is_never_free() {
    let clock = Arc::new(ManualClock::new(0));
    let mut ledger = Ledger::new(clock);
    ledger.add_price(
        MODEL,
        Price {
            per_call_minor: 0,
            input_per_mtok_minor: 1,
            output_per_mtok_minor: 0,
        },
    );
    let account = ledger.add_account(account_budget(), policy()).unwrap();
    let task = ledger.open_task(account, task_budget(), policy()).unwrap();
    // One token at 1 minor unit per million costs 1, not 0.
    let admission = ledger.reserve(task, &call(1, 0, b"one")).unwrap();
    let s = ledger
        .settle(
            admission.reservation,
            Outcome::Completed(Usage {
                input_tokens: 1,
                output_tokens: 0,
            }),
        )
        .unwrap();
    assert_eq!(s.charged_money_minor, 1);
}
