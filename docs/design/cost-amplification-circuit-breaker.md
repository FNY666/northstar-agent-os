# Cost-amplification circuit breaker: a budget-shaped ceiling at the tool boundary

Status: implemented (`components/northstar-agent-runtime/cost_circuit_breaker.py`).
Version pin: `cost-circuit-breaker.v1`. Schema pin: `northstar.cost-circuit-breaker.v1`.

## 1. The problem this slice solves

Northstar's ceilings are all *count* ceilings:

| ceiling | question it answers | where it lives |
| --- | --- | --- |
| turns | how many times may the loop spin | `loop.py` `RuntimeConfig.max_turns` |
| tool calls | how many tool calls may one run make | `loop.py` `RuntimeConfig.max_tool_calls` |
| run budget | how much may one run spend | `loop.py` `RuntimeConfig.max_budget_usd`, `budget.py` |
| per-call budget | does this call fit the run's budget | `per_call_budget.py` |

Every one of them bounds a run that is **already burning**. None of them bounds
the *shape* of the burn, so three wallet-draining shapes pass through all four:

**Always-pending amplification.** A tool answers "still pending". The model
calls it again. Each individual call is legal, each is cheap, and the
aggregate is a wallet drain. The tool-call ceiling eventually fires -- but
only after the money is gone, and the model tokens spent re-reading the same
pending answer are themselves part of the cost. The shape is not visible to a
ceiling that only counts.

**Repeat-call loop.** The same call signature, over and over. A legitimate
task that makes thirty calls of one signature is *not* a loop, so a count
ceiling cannot tell the two apart: it either kills the legitimate task or
lets the loop run to its ceiling.

**Over-daily-budget.** One task is within its budget and the *day* is not. A
per-task ceiling says nothing about the day, so a wallet drains across many
small, individually-fine tasks -- the shape that makes a denial of service
cheap to mount and hard to see, because no single task looks wrong.

This slice adds the fourth thing: a **budget-shaped** ceiling that trips on
the shape of the burn and not only on its size, and that is **fail-closed** on
every rule.

## 2. The mechanism

A `CostCircuitBreaker` instance is shared by every task on a host. Before a
tool call, the caller asks it:

```python
decision = breaker.check(
    "poll",                       # the tool
    {"job": "j1"},                # the arguments
    cost_usd=0.01,                # the DECLARED estimate
    task="task-42",               # the task scope
    day="2026-12-16",             # the day scope
    seq=next(counter),            # the caller's monotonic counter
)
if not decision.allowed:
    ...  # do not make the call; report decision.denial_reason
```

`decision.allowed` is the only thing a caller must read. When it is `False`,
`decision.denial_kind` names the rule that fired and `decision.denial_reason`
is the text to hand to the model and the operator.

### 2.1 The four rules, and the order they fire in

| kind | fires when |
| --- | --- |
| `deny:cost:task_budget` | the call would push this task's spend over its ceiling |
| `deny:cost:daily_budget` | the call would push this day's spend over its ceiling |
| `deny:cost:rate_limit` | too many calls landed inside the rate-limit window |
| `deny:cost:loop` | the same call signature repeated past the threshold |

The order is part of the contract. The task budget is checked first, then the
daily budget, then the rate limit, then the loop breaker. The order matters
because the reasons are what an operator reads: a wallet that is empty for
the day says so, rather than blaming the shape of the last call.

### 2.2 A refused call spends nothing

The estimate is booked only when the call is allowed. So the attempts that
were refused cost nothing, and the budget is not consumed by the attempts
that did not happen. This is what makes the gate a gate rather than a meter:
a meter that reports the cost after the fact has already spent it.

The exact boundary is allowed: a call that brings the spend *to* the ceiling
fits, and only a call that would push it *over* is refused.

### 2.3 The call signature

The signature is what the loop breaker counts, so it must be the same for two
calls that mean the same thing and different for two that do not:

* the **tool name** is part of it -- the same arguments to two different tools
  are two different calls;
* the **arguments** are canonicalised with sorted keys, so argument order does
  not matter;
* the **bookkeeping ids** are dropped. A poll that carries a fresh
  `call_id` / `request_id` / `correlation_id` / `trace_id` / `invocation_id`
  every time is the *same* poll; counting it as a new one would blind the
  breaker to the very shape it exists to catch. The dropped-key list is a
  fixed, narrow tuple and the host may extend it through
  `ignored_argument_keys`.

An argument that is not JSON-serialisable falls back to `repr` rather than
raising: a crash at the tool boundary is a denial of service by the breaker
itself.

### 2.4 The scopes

* **Task scope** (`task`) bounds the task budget and counts the loop.
* **Day scope** (`day`) bounds the daily budget. When the caller supplies no
  day key, every task in the instance shares **one** day bucket. That default
  is deliberate: a per-task default would silently defeat the daily rule,
  because each task would then have its own fresh day.

### 2.5 The compute bottleneck

A latency or sponge attack does not spend tokens; it spends *wall-clock
against a concurrent agent*, and it holds the tool boundary open. So the
budget model counts **calls** and **declared cost**, and the rate limit is
what bounds a call that returns slowly:

* a sponge that answers "pending" at a steady rate is caught by the **loop
  breaker** -- the signature does not change;
* a sponge that answers at a variable rate is caught by the **rate limit** --
  the calls land faster than the window allows;
* either way the ceiling is on the **boundary**, not on the provider's bill.
  Compute is the binding constraint: an agent that can spend unbounded
  compute is an agent with an unbounded blast radius.

### 2.6 Fail-closed configuration

A misconfiguration is a refusal at construction, never a default that
quietly changes the policy:

* a non-positive or non-numeric budget is refused;
* a `bool` is refused as a budget, because `True` is an int in Python and a
  budget of `True` dollars is a mistake;
* a rate limit below one is refused;
* a loop threshold below **two** is refused, because a threshold of one would
  refuse every call, including a legitimate one;
* a non-tuple or non-string `ignored_argument_keys` is refused.

A ceiling of `None` is *off*, not *unlimited-but-checked*: there is no
default budget, because a default budget is a policy choice this module must
not make for the host.

## 3. What was NOT changed

This slice adds one module and touches no existing module's behaviour. The
gate is a standalone, tested API; no existing call site calls it yet.

## 4. What is driven, for real

`components/northstar-agent-runtime/tests/test_cost_circuit_breaker.py` drives
the gate through real calls, not through a stub:

* the always-pending shape: a poll that keeps answering "pending" is
  breakered on the third repetition, and the breakered polls **burn no
  further tokens** -- the booked spend stays at the two allowed calls;
* the repeat-call loop: the same signature trips the breaker;
* the over-daily-budget shape: three tasks, each individually within its
  budget, together exceed the day, and the fourth call is refused by the
  daily rule;
* a refused call spends nothing on the task **or** on the day;
* the rate limit refuses the call after the window is full, and the window
  slides so a call outside it is allowed;
* the loop breaker does **not** trip on a different tool, on a different
  argument, on an alternating pair, or on a different task;
* the bookkeeping ids are not part of the call;
* **a normal long task is not killed**: 200 distinct calls are all allowed,
  a call repeated a few times is allowed, and a task with no ceilings
  configured is never refused;
* every misconfiguration above is refused at construction;
* the module reads no wall clock (asserted by walking its own AST).

## 5. The teeth

44 tests. The mutant probe is `s31_mutant_probe.py` in the window scratch
directory: 28 mutants, each changing ONE behaviour in the module, each
required to be noticed by the teeth. The probe reports a stale pattern as
SKIPPED, never as a survivor.

| group | mutants |
| --- | --- |
| the per-task budget | refuses / does not refuse / refuses at twice the ceiling / a refused call still charges |
| the per-day budget | refuses / never refuses / is a per-task bucket / the day defaults to the task |
| the rate limit | refuses / never refuses / the window does not slide / is off when configured |
| the loop breaker | never refuses / counts a threshold too high / is global rather than per task / the signature keeps the bookkeeping ids / the signature drops the tool name / the signature is order-sensitive / the counter resets on every call |
| the normal long task | the breaker refuses every call / kills a task that repeats a call a few times |
| fail-closed configuration | a negative budget / a zero rate limit / a threshold of one / a boolean budget / a string budget |
| the reporting | the refusals are not counted / the refusal does not name the rule / the report does not carry the spend |
| the wall clock | `import time` / `from datetime import datetime` |

Two of these mutants were found to SURVIVE the first run, and both were real:

* **M12 (the loop breaker is global, not per task)** -- the teeth had no
  test for the per-task scoping the docstring claimed, so a global counter
  passed. Two teeth were added: two tasks polling the same job do not trip
  each other, and one task still trips while another polls.
* **M03 (a refused call still charges)** -- the mutant as first written was a
  no-op, which measures nothing. It was re-anchored on the refusal's booking
  path and then killed.

## 6. Open items

* **The gate is not yet wired into a caller.** It is a standalone module with
  a tested API; no existing call site calls it yet. The wiring -- a call site
  in `loop.py`'s dispatch path that consults the breaker before a tool
  executes -- is the obvious next slice, and it is the slice that makes the
  acceptance criteria observable in a live run.
* **The cost is declared, not metered.** See the module's honest scope. A
  caller that declares zero cost burns a zero-cost budget. Wiring the
  breaker to `per_call_budget`'s estimate path is part of that next slice.
* **The day is a caller-supplied key, not a calendar.** There is no
  wall-clock read, so "the day" is whatever the host calls a day, and a host
  that passes the same key forever has one infinite day.
* **A quiet breaker means "no known amplification shape", never "no
  amplification".** The gate sees only the calls routed through it.
* **An alternating pattern is not a loop.** Two calls that alternate forever
  are usually a legitimate fan-out, and a breaker that killed it would kill
  real work.
