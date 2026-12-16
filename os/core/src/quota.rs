//! Quota accounting and hard budget gates for model calls (task 22).
//!
//! Offline and deterministic: no provider client, no network, no sleeping. Time
//! comes from an injected [`Clock`]. Money is integer minor units. Every call is
//! *reserved* against its worst case before it may run, then *settled* to the
//! actual usage. A refused call never reaches the provider.
//!
//! Budgets form a carve-out tree: account → task → sub-agent. A node's
//! allocation is taken out of its parent's available budget when the node opens,
//! so a child can never spend what its parent does not hold, and a parent cannot
//! spend what it has handed to an open child. Unused allocation returns to the
//! parent when the child closes.

use std::{collections::BTreeMap, sync::Arc};

use crate::revocation::Clock;

/// Reasoning effort, ordered from least to most. The gate enforces a ceiling.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Effort {
    Minimal,
    Low,
    Medium,
    High,
}

/// Tokens actually consumed by one call, as reported by the provider.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Usage {
    pub input_tokens: u64,
    pub output_tokens: u64,
}

/// Trusted price table entry, in integer minor units. Per-call fixed charge plus
/// a per-million-token rate for input and output. Costs round **up**.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Price {
    pub per_call_minor: u64,
    pub input_per_mtok_minor: u64,
    pub output_per_mtok_minor: u64,
}

/// Budget dimensions that are carved out of the parent and never exceeded.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Allocation {
    pub tokens: u64,
    pub money_minor: u64,
    pub steps: u64,
}

/// Per-call caps, loop limits and wall clock. A child may only tighten these.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Policy {
    /// Input plus output tokens of a single call.
    pub max_call_tokens: u64,
    /// Input (context) tokens of a single call.
    pub max_context_tokens: u64,
    /// The `max_tokens` cap that the gate hands to the provider.
    pub max_output_tokens: u64,
    pub max_call_money_minor: u64,
    pub max_effort: Effort,
    /// Admitted calls with identical parameters, per task including sub-agents.
    pub max_identical_calls: u64,
    /// Wall clock from the moment the node opens.
    pub wall_millis: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct NodeId(usize);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ReservationId(u64);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NodeKind {
    Account,
    Task,
    SubAgent,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Dimension {
    Tokens,
    MoneyMinor,
    Steps,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WideningField {
    Tokens,
    MoneyMinor,
    Steps,
    MaxCallTokens,
    MaxContextTokens,
    MaxOutputTokens,
    MaxCallMoney,
    MaxEffort,
    MaxIdenticalCalls,
    WallClock,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReservationState {
    Open,
    Settled,
    Released,
}

/// What a node has consumed and what it still holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChildReport {
    pub kind: NodeKind,
    pub cap: Allocation,
    pub used: Allocation,
    pub reserved_tokens: u64,
    pub reserved_money_minor: u64,
    pub open_reservations: u64,
}

/// The parameters of one model call, before it runs. The caller supplies the input
/// estimate, which must be an upper bound. Settlement detects an understatement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CallSpec<'a> {
    pub model: &'a str,
    pub input_tokens: u64,
    pub max_output_tokens: u64,
    pub effort: Effort,
    /// Canonical parameters. Identical bytes count as an identical call.
    pub params: &'a [u8],
}

/// The grant the provider must be called with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Admission {
    pub reservation: ReservationId,
    pub max_output_tokens: u64,
    pub effort: Effort,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// The provider answered and reported its usage.
    Completed(Usage),
    /// The call was refused or failed before any provider work. Nothing is charged.
    NotExecuted,
    /// The call may have run but its usage is unknown. The full reservation is charged.
    UnknownUsage,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Failure {
    NotExecuted,
    UnknownUsage,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Settlement {
    pub charged_tokens: u64,
    pub charged_money_minor: u64,
    pub refunded_tokens: u64,
    pub refunded_money_minor: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuotaError {
    UnknownNode,
    UnknownReservation,
    /// The node is closed.
    Closed,
    /// The node or an ancestor overran its reservation. Calls are refused.
    Tainted,
    /// The clock went backwards. Every later operation is refused.
    ClockRegressed {
        last_millis: u64,
        now_millis: u64,
    },
    Poisoned,
    DeadlineExceeded {
        deadline_millis: u64,
        now_millis: u64,
    },
    UnknownModel,
    ContextLimit {
        requested: u64,
        limit: u64,
    },
    OutputLimit {
        requested: u64,
        limit: u64,
    },
    EffortLimit {
        requested: Effort,
        limit: Effort,
    },
    CallTokenLimit {
        requested: u64,
        limit: u64,
    },
    CallMoneyLimit {
        requested: u64,
        limit: u64,
    },
    IdenticalCallLimit {
        limit: u64,
    },
    StepLimit {
        limit: u64,
    },
    /// The node's own budget is exhausted in this dimension.
    BudgetExhausted {
        dimension: Dimension,
    },
    /// A sub-agent reached its 90% ceiling. The report says what it spent.
    SoftLimitReached(ChildReport),
    /// A child asked for more than its parent holds or allows.
    Widening {
        field: WideningField,
    },
    /// The node kind cannot have a child of this kind, or cannot make calls.
    WrongNode,
    OpenReservations {
        count: u64,
    },
    OpenChildren {
        count: u64,
    },
    /// The provider reported more than the reservation covered.
    Overrun {
        reserved: Usage,
        actual: Usage,
    },
    /// The reservation is not in the state the operation needs.
    NotOpen {
        state: ReservationState,
    },
    Arithmetic,
    AccountingInvariant,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RunError {
    Refused(QuotaError),
    Failed(Failure),
    Settle(QuotaError),
}

/// The 90% ceiling for a sub-agent. Other kinds use their full allocation.
const SUB_AGENT_PERCENT: u128 = 90;

fn ceiling(kind: NodeKind, cap: u64) -> u64 {
    match kind {
        NodeKind::SubAgent => u64::try_from(u128::from(cap) * SUB_AGENT_PERCENT / 100)
            .expect("90% of a u64 fits in a u64"),
        _ => cap,
    }
}

/// The money cost of a call at the given price. Rounds up per component, so a
/// fraction of a minor unit is never free.
fn cost(price: Price, input: u64, output: u64) -> Result<u64, QuotaError> {
    fn ceil(tokens: u64, rate: u64) -> Result<u64, QuotaError> {
        let product = u128::from(tokens) * u128::from(rate);
        u64::try_from(product.div_ceil(1_000_000)).map_err(|_| QuotaError::Arithmetic)
    }
    let input_cost = ceil(input, price.input_per_mtok_minor)?;
    let output_cost = ceil(output, price.output_per_mtok_minor)?;
    price
        .per_call_minor
        .checked_add(input_cost)
        .and_then(|sum| sum.checked_add(output_cost))
        .ok_or(QuotaError::Arithmetic)
}

fn checked_add(a: u64, b: u64) -> Result<u64, QuotaError> {
    a.checked_add(b).ok_or(QuotaError::Arithmetic)
}

fn checked_sub(a: u64, b: u64) -> Result<u64, QuotaError> {
    a.checked_sub(b).ok_or(QuotaError::AccountingInvariant)
}

fn add_alloc(a: Allocation, b: Allocation) -> Result<Allocation, QuotaError> {
    Ok(Allocation {
        tokens: checked_add(a.tokens, b.tokens)?,
        money_minor: checked_add(a.money_minor, b.money_minor)?,
        steps: checked_add(a.steps, b.steps)?,
    })
}

fn sub_alloc(a: Allocation, b: Allocation) -> Result<Allocation, QuotaError> {
    Ok(Allocation {
        tokens: checked_sub(a.tokens, b.tokens)?,
        money_minor: checked_sub(a.money_minor, b.money_minor)?,
        steps: checked_sub(a.steps, b.steps)?,
    })
}

#[derive(Debug, Clone)]
struct Node {
    kind: NodeKind,
    parent: Option<usize>,
    cap: Allocation,
    policy: Policy,
    deadline_millis: u64,
    /// Consumed for good: settled tokens and money, and every admitted step.
    used: Allocation,
    /// Held by open reservations of this node.
    reserved_tokens: u64,
    reserved_money_minor: u64,
    /// Allocation handed to open children.
    carved: Allocation,
    open_children: u64,
    open_reservations: u64,
    identical: BTreeMap<Vec<u8>, u64>,
    tainted: bool,
    closed: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    Open,
    Settled,
    Released,
}

#[derive(Debug, Clone, Copy)]
struct Reservation {
    node: usize,
    price: Price,
    input: u64,
    max_output: u64,
    tokens: u64,
    money_minor: u64,
    state: State,
}

/// The ledger. Single owner: every state change goes through `&mut self`.
pub struct Ledger {
    clock: Arc<dyn Clock>,
    prices: BTreeMap<String, Price>,
    nodes: Vec<Node>,
    reservations: Vec<Reservation>,
    last_millis: Option<u64>,
    poisoned: bool,
}

impl Ledger {
    pub fn new(clock: Arc<dyn Clock>) -> Self {
        Self {
            clock,
            prices: BTreeMap::new(),
            nodes: Vec::new(),
            reservations: Vec::new(),
            last_millis: None,
            poisoned: false,
        }
    }

    /// Register a model. A call to an unregistered model is refused.
    pub fn add_price(&mut self, model: &str, price: Price) {
        self.prices.insert(model.to_owned(), price);
    }

    /// Open a top-level account (the per-user budget).
    pub fn add_account(
        &mut self,
        allocation: Allocation,
        policy: Policy,
    ) -> Result<NodeId, QuotaError> {
        self.open(None, NodeKind::Account, allocation, policy)
    }

    /// Open a task under an account. The task allocation is carved from the
    /// account's available budget, and the policy may only tighten the account's.
    pub fn open_task(
        &mut self,
        account: NodeId,
        allocation: Allocation,
        policy: Policy,
    ) -> Result<NodeId, QuotaError> {
        let parent = self.index(account)?;
        if self.nodes[parent].kind != NodeKind::Account {
            return Err(QuotaError::WrongNode);
        }
        self.open(Some(parent), NodeKind::Task, allocation, policy)
    }

    /// Spawn a sub-agent under a task or another sub-agent. Its budget must fit
    /// inside the parent's available budget, and it stops at 90% of its allocation.
    pub fn spawn_sub_agent(
        &mut self,
        parent: NodeId,
        allocation: Allocation,
        policy: Policy,
    ) -> Result<NodeId, QuotaError> {
        let parent = self.index(parent)?;
        if self.nodes[parent].kind == NodeKind::Account {
            return Err(QuotaError::WrongNode);
        }
        self.open(Some(parent), NodeKind::SubAgent, allocation, policy)
    }

    fn open(
        &mut self,
        parent: Option<usize>,
        kind: NodeKind,
        allocation: Allocation,
        policy: Policy,
    ) -> Result<NodeId, QuotaError> {
        let now = self.observe()?;
        let deadline_millis = now
            .checked_add(policy.wall_millis)
            .ok_or(QuotaError::Arithmetic)?;
        if let Some(p) = parent {
            let parent_node = &self.nodes[p];
            if parent_node.closed {
                return Err(QuotaError::Closed);
            }
            if parent_node.tainted {
                return Err(QuotaError::Tainted);
            }
            if now >= parent_node.deadline_millis {
                return Err(QuotaError::DeadlineExceeded {
                    deadline_millis: parent_node.deadline_millis,
                    now_millis: now,
                });
            }
            let available = self.available(p)?;
            if allocation.tokens > available.tokens {
                return Err(QuotaError::Widening {
                    field: WideningField::Tokens,
                });
            }
            if allocation.money_minor > available.money_minor {
                return Err(QuotaError::Widening {
                    field: WideningField::MoneyMinor,
                });
            }
            if allocation.steps > available.steps {
                return Err(QuotaError::Widening {
                    field: WideningField::Steps,
                });
            }
            let limit = parent_node.policy;
            let attenuations = [
                (
                    policy.max_call_tokens <= limit.max_call_tokens,
                    WideningField::MaxCallTokens,
                ),
                (
                    policy.max_context_tokens <= limit.max_context_tokens,
                    WideningField::MaxContextTokens,
                ),
                (
                    policy.max_output_tokens <= limit.max_output_tokens,
                    WideningField::MaxOutputTokens,
                ),
                (
                    policy.max_call_money_minor <= limit.max_call_money_minor,
                    WideningField::MaxCallMoney,
                ),
                (
                    policy.max_effort <= limit.max_effort,
                    WideningField::MaxEffort,
                ),
                (
                    policy.max_identical_calls <= limit.max_identical_calls,
                    WideningField::MaxIdenticalCalls,
                ),
                (
                    deadline_millis <= parent_node.deadline_millis,
                    WideningField::WallClock,
                ),
            ];
            if let Some((_, field)) = attenuations.iter().find(|(ok, _)| !ok) {
                return Err(QuotaError::Widening { field: *field });
            }
        }
        let index = self.nodes.len();
        self.nodes.push(Node {
            kind,
            parent,
            cap: allocation,
            policy,
            deadline_millis,
            used: Allocation::default(),
            reserved_tokens: 0,
            reserved_money_minor: 0,
            carved: Allocation::default(),
            open_children: 0,
            open_reservations: 0,
            identical: BTreeMap::new(),
            tainted: false,
            closed: false,
        });
        if let Some(p) = parent {
            let parent_node = &mut self.nodes[p];
            parent_node.carved = add_alloc(parent_node.carved, allocation)?;
            parent_node.open_children = checked_add(parent_node.open_children, 1)?;
        }
        Ok(NodeId(index))
    }

    /// Gate one call. Refusal happens here, before the provider may be called.
    /// On success the worst case is reserved and the admission is returned.
    pub fn reserve(&mut self, node: NodeId, call: &CallSpec<'_>) -> Result<Admission, QuotaError> {
        let now = self.observe()?;
        let leaf = self.index(node)?;
        let kind = self.nodes[leaf].kind;
        if kind == NodeKind::Account {
            return Err(QuotaError::WrongNode);
        }
        if self.nodes[leaf].closed {
            return Err(QuotaError::Closed);
        }
        let chain = self.chain(leaf);
        for &i in &chain {
            if self.nodes[i].tainted {
                return Err(QuotaError::Tainted);
            }
            if now >= self.nodes[i].deadline_millis {
                return Err(QuotaError::DeadlineExceeded {
                    deadline_millis: self.nodes[i].deadline_millis,
                    now_millis: now,
                });
            }
        }
        let price = *self
            .prices
            .get(call.model)
            .ok_or(QuotaError::UnknownModel)?;
        let policy = self.nodes[leaf].policy;

        // Per-call caps: context, max_tokens, reasoning effort, call tokens, call money.
        if call.input_tokens > policy.max_context_tokens {
            return Err(QuotaError::ContextLimit {
                requested: call.input_tokens,
                limit: policy.max_context_tokens,
            });
        }
        if call.max_output_tokens > policy.max_output_tokens {
            return Err(QuotaError::OutputLimit {
                requested: call.max_output_tokens,
                limit: policy.max_output_tokens,
            });
        }
        if call.effort > policy.max_effort {
            return Err(QuotaError::EffortLimit {
                requested: call.effort,
                limit: policy.max_effort,
            });
        }
        let tokens = checked_add(call.input_tokens, call.max_output_tokens)?;
        if tokens > policy.max_call_tokens {
            return Err(QuotaError::CallTokenLimit {
                requested: tokens,
                limit: policy.max_call_tokens,
            });
        }
        let money = cost(price, call.input_tokens, call.max_output_tokens)?;
        if money > policy.max_call_money_minor {
            return Err(QuotaError::CallMoneyLimit {
                requested: money,
                limit: policy.max_call_money_minor,
            });
        }

        // Identical parameters: counted on every node up to and including the task,
        // so a sub-agent cannot reset the loop limit by spawning.
        let mut key = call.model.as_bytes().to_vec();
        key.push(0);
        key.extend_from_slice(call.params);
        let mut counted = Vec::new();
        for &i in &chain {
            counted.push(i);
            let count = self.nodes[i].identical.get(&key).copied().unwrap_or(0);
            let limit = self.nodes[i].policy.max_identical_calls;
            if checked_add(count, 1)? > limit {
                return Err(QuotaError::IdenticalCallLimit { limit });
            }
            if self.nodes[i].kind == NodeKind::Task {
                break;
            }
        }

        // The node's own budget: steps, then tokens and money. A sub-agent's
        // ceiling is 90% of its allocation, and reaching it reports.
        self.check_fits(leaf, Dimension::Steps, 1, 0)?;
        self.check_fits(leaf, Dimension::Tokens, tokens, 0)?;
        self.check_fits(leaf, Dimension::MoneyMinor, 0, money)?;

        // Commit. Nothing above mutated state.
        for &i in &counted {
            let entry = self.nodes[i].identical.entry(key.clone()).or_insert(0);
            *entry += 1;
        }
        let node_mut = &mut self.nodes[leaf];
        node_mut.used.steps = checked_add(node_mut.used.steps, 1)?;
        node_mut.reserved_tokens = checked_add(node_mut.reserved_tokens, tokens)?;
        node_mut.reserved_money_minor = checked_add(node_mut.reserved_money_minor, money)?;
        node_mut.open_reservations = checked_add(node_mut.open_reservations, 1)?;
        let id = ReservationId(self.reservations.len() as u64);
        self.reservations.push(Reservation {
            node: leaf,
            price,
            input: call.input_tokens,
            max_output: call.max_output_tokens,
            tokens,
            money_minor: money,
            state: State::Open,
        });
        Ok(Admission {
            reservation: id,
            max_output_tokens: call.max_output_tokens,
            effort: call.effort,
        })
    }

    /// Settle an open reservation. Each id settles at most once.
    pub fn settle(
        &mut self,
        reservation: ReservationId,
        outcome: Outcome,
    ) -> Result<Settlement, QuotaError> {
        self.observe()?;
        let r = *self
            .reservations
            .get(reservation.0 as usize)
            .ok_or(QuotaError::UnknownReservation)?;
        if r.state != State::Open {
            return Err(QuotaError::NotOpen {
                state: r.state.into(),
            });
        }
        let node = r.node;
        let (charge_tokens, charge_money, refund_tokens, refund_money, result) = match outcome {
            Outcome::NotExecuted => (0, 0, r.tokens, r.money_minor, Ok(())),
            Outcome::UnknownUsage => (r.tokens, r.money_minor, 0, 0, Ok(())),
            Outcome::Completed(actual) => {
                let actual_tokens = checked_add(actual.input_tokens, actual.output_tokens)?;
                if actual.input_tokens > r.input || actual.output_tokens > r.max_output {
                    let overrun = QuotaError::Overrun {
                        reserved: Usage {
                            input_tokens: r.input,
                            output_tokens: r.max_output,
                        },
                        actual,
                    };
                    (r.tokens, r.money_minor, 0, 0, Err(overrun))
                } else {
                    let actual_money = cost(r.price, actual.input_tokens, actual.output_tokens)?;
                    (
                        actual_tokens,
                        actual_money,
                        checked_sub(r.tokens, actual_tokens)?,
                        checked_sub(r.money_minor, actual_money)?,
                        Ok(()),
                    )
                }
            }
        };
        let overrun = result.is_err();
        {
            let n = &mut self.nodes[node];
            n.reserved_tokens = checked_sub(n.reserved_tokens, r.tokens)?;
            n.reserved_money_minor = checked_sub(n.reserved_money_minor, r.money_minor)?;
            n.open_reservations = checked_sub(n.open_reservations, 1)?;
            n.used.tokens = checked_add(n.used.tokens, charge_tokens)?;
            n.used.money_minor = checked_add(n.used.money_minor, charge_money)?;
        }
        if overrun {
            self.taint_to_task(node);
        }
        self.reservations[reservation.0 as usize].state = if outcome == Outcome::NotExecuted {
            State::Released
        } else {
            State::Settled
        };
        result?;
        Ok(Settlement {
            charged_tokens: charge_tokens,
            charged_money_minor: charge_money,
            refunded_tokens: refund_tokens,
            refunded_money_minor: refund_money,
        })
    }

    /// Gate, call the provider through `f`, then settle according to its result.
    /// `f` receives only the admitted, capped grant.
    pub fn run<F>(
        &mut self,
        node: NodeId,
        call: &CallSpec<'_>,
        f: F,
    ) -> Result<Settlement, RunError>
    where
        F: FnOnce(&Admission) -> Result<Usage, Failure>,
    {
        let admission = self.reserve(node, call).map_err(RunError::Refused)?;
        match f(&admission) {
            Ok(usage) => self
                .settle(admission.reservation, Outcome::Completed(usage))
                .map_err(RunError::Settle),
            Err(Failure::NotExecuted) => {
                self.settle(admission.reservation, Outcome::NotExecuted)
                    .map_err(RunError::Settle)?;
                Err(RunError::Failed(Failure::NotExecuted))
            }
            Err(Failure::UnknownUsage) => {
                self.settle(admission.reservation, Outcome::UnknownUsage)
                    .map_err(RunError::Settle)?;
                Err(RunError::Failed(Failure::UnknownUsage))
            }
        }
    }

    /// Close a node. Refused while it has open reservations or open children, so a
    /// leaked reservation is reported instead of silently dropped. Unused
    /// allocation returns to the parent.
    pub fn close(&mut self, node: NodeId) -> Result<ChildReport, QuotaError> {
        self.observe()?;
        let i = self.index(node)?;
        if self.nodes[i].closed {
            return Err(QuotaError::Closed);
        }
        if self.nodes[i].open_reservations > 0 {
            return Err(QuotaError::OpenReservations {
                count: self.nodes[i].open_reservations,
            });
        }
        if self.nodes[i].open_children > 0 {
            return Err(QuotaError::OpenChildren {
                count: self.nodes[i].open_children,
            });
        }
        let report = self.report_of(i);
        if let Some(p) = self.nodes[i].parent {
            let cap = self.nodes[i].cap;
            let used = self.nodes[i].used;
            let parent = &mut self.nodes[p];
            parent.carved = sub_alloc(parent.carved, cap)?;
            parent.open_children = checked_sub(parent.open_children, 1)?;
            parent.used = add_alloc(parent.used, used)?;
        }
        self.nodes[i].closed = true;
        Ok(report)
    }

    /// The node's consumption as it stands, without changing anything.
    pub fn report(&self, node: NodeId) -> Result<ChildReport, QuotaError> {
        let i = self.index(node)?;
        Ok(self.report_of(i))
    }

    /// Budget a node can still hand out: its allocation minus everything it has used,
    /// holds, or has given to open children.
    pub fn available_to(&self, node: NodeId) -> Result<Allocation, QuotaError> {
        let i = self.index(node)?;
        self.available(i)
    }

    fn report_of(&self, i: usize) -> ChildReport {
        let n = &self.nodes[i];
        ChildReport {
            kind: n.kind,
            cap: n.cap,
            used: n.used,
            reserved_tokens: n.reserved_tokens,
            reserved_money_minor: n.reserved_money_minor,
            open_reservations: n.open_reservations,
        }
    }

    /// Clock reads must never go backwards. The first regression poisons the ledger.
    fn observe(&mut self) -> Result<u64, QuotaError> {
        if self.poisoned {
            return Err(QuotaError::Poisoned);
        }
        let now = self.clock.now_millis();
        if let Some(last) = self.last_millis {
            if now < last {
                self.poisoned = true;
                return Err(QuotaError::ClockRegressed {
                    last_millis: last,
                    now_millis: now,
                });
            }
        }
        self.last_millis = Some(now);
        Ok(now)
    }

    fn index(&self, node: NodeId) -> Result<usize, QuotaError> {
        if node.0 < self.nodes.len() {
            Ok(node.0)
        } else {
            Err(QuotaError::UnknownNode)
        }
    }

    /// The node itself, then each ancestor up to the root.
    fn chain(&self, mut i: usize) -> Vec<usize> {
        let mut out = vec![i];
        while let Some(p) = self.nodes[i].parent {
            out.push(p);
            i = p;
        }
        out
    }

    fn available(&self, i: usize) -> Result<Allocation, QuotaError> {
        let n = &self.nodes[i];
        let held = add_alloc(
            add_alloc(
                n.used,
                Allocation {
                    tokens: n.reserved_tokens,
                    money_minor: n.reserved_money_minor,
                    steps: 0,
                },
            )?,
            n.carved,
        )?;
        sub_alloc(n.cap, held)
    }

    /// Check that `need_*` more of each dimension fits under the node's ceiling.
    fn check_fits(
        &self,
        i: usize,
        dimension: Dimension,
        tokens: u64,
        money: u64,
    ) -> Result<(), QuotaError> {
        let n = &self.nodes[i];
        let (held, cap, charge) = match dimension {
            Dimension::Steps => (checked_add(n.used.steps, n.carved.steps)?, n.cap.steps, 1),
            Dimension::Tokens => (
                checked_add(
                    checked_add(n.used.tokens, n.reserved_tokens)?,
                    n.carved.tokens,
                )?,
                n.cap.tokens,
                tokens,
            ),
            Dimension::MoneyMinor => (
                checked_add(
                    checked_add(n.used.money_minor, n.reserved_money_minor)?,
                    n.carved.money_minor,
                )?,
                n.cap.money_minor,
                money,
            ),
        };
        let needed = checked_add(held, charge)?;
        if needed <= ceiling(n.kind, cap) {
            return Ok(());
        }
        if n.kind == NodeKind::SubAgent {
            return Err(QuotaError::SoftLimitReached(self.report_of(i)));
        }
        Err(match dimension {
            Dimension::Steps => QuotaError::StepLimit { limit: cap },
            _ => QuotaError::BudgetExhausted { dimension },
        })
    }

    /// Taint from the node up to and including its nearest task.
    fn taint_to_task(&mut self, leaf: usize) {
        for i in self.chain(leaf) {
            self.nodes[i].tainted = true;
            if self.nodes[i].kind == NodeKind::Task {
                break;
            }
        }
    }
}

impl From<State> for ReservationState {
    fn from(state: State) -> Self {
        match state {
            State::Open => Self::Open,
            State::Settled => Self::Settled,
            State::Released => Self::Released,
        }
    }
}
