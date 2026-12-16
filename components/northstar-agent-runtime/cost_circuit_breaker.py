"""Cost-amplification circuit breaker: a budget-shaped ceiling at the tool boundary.

WHAT WAS MISSING
----------------
Northstar's ceilings are all *count* ceilings:

* ``loop.py`` owns ``max_turns``, ``max_tool_calls`` and ``max_budget_usd``;
* ``per_call_budget.py`` gates a single call's estimate against the run ceiling;
* ``budget.py`` prices the run from provider-reported usage;
* ``provider_retry.py`` bounds the *provider transport's* retry budget;
* ``intent_bound_retry.py`` asks whether a retry still serves the intent.

Every one of them bounds a run that is **already burning**.  None of them
bounds the *shape* of the burn, so three wallet-draining shapes pass through
all of them:

**Always-pending amplification.**  A tool answers "still pending".  The model
calls it again.  Each individual call is legal, each is cheap, and the
aggregate is a wallet drain.  The tool-call ceiling eventually fires -- but
only after the money is gone, and the model tokens spent re-reading the same
pending answer are themselves part of the cost.  The shape is not visible to
a ceiling that only counts.

**Repeat-call loop.**  The same call signature, over and over.  A legitimate
task that makes thirty calls of one signature is *not* a loop, so a count
ceiling cannot tell the two apart: it either kills the legitimate task or
lets the loop run to its ceiling.

**Over-daily-budget.**  One task is within its budget and the *day* is not.
A per-task ceiling says nothing about the day, so a wallet drains across
many small, individually-fine tasks -- the shape that makes a denial of
service cheap to mount and hard to see.

This module is the fourth thing: a **budget-shaped** ceiling that trips on
the shape of the burn and not only on its size, and that is **fail-closed**
on every rule.

THE FOUR RULES
--------------
Every rule is checked at the tool boundary, BEFORE the call, and every
refusal names the rule that fired:

=========================  ==========================================================
``DENY_TASK_BUDGET``       the call would push this task's spend over its ceiling
``DENY_DAILY_BUDGET``      the call would push this day's spend over its ceiling
``DENY_RATE_LIMIT``        too many calls landed inside the rate-limit window
``DENY_LOOP``              the same call signature repeated past the threshold
=========================  ==========================================================

A refused call spends **nothing**: the estimate is not charged, so the
budget is not consumed by the attempts that were refused.  That is what
makes the gate a gate rather than a meter -- the amplification stops before
the money is gone.

THE COMPUTE BOTTLENECK
----------------------
A latency or sponge attack does not spend tokens; it spends *wall-clock
against a concurrent agent*, and it holds the tool boundary open.  So the
budget model here counts **calls** and **declared cost**, and the rate limit
is what bounds a call that returns slowly: a sponge that answers "pending"
at a steady rate is caught by the loop breaker, and one that answers at a
variable rate is caught by the rate limit.  Compute is the binding
constraint -- an agent that can spend unbounded compute is an agent with an
unbounded blast radius -- so the ceiling is on the *boundary*, not on the
provider's bill.

HONEST SCOPE
------------
* **The cost is DECLARED, not metered.**  The gate bounds the cost the
  caller says the call will cost.  A caller that declares zero cost burns a
  zero-cost budget, whatever the call actually cost.  Real metering needs
  provider invoices or host cooperation, which is outside this module.
* **The day is a caller-supplied key, not a calendar.**  There is no
  wall-clock read (the module imports neither ``time`` nor ``datetime``), so
  "the day" is whatever the host calls a day.  A host that passes the same
  key forever has one infinite day.  With no key given, every task in the
  instance shares one day bucket -- that is the default, because a
  per-task default would silently defeat the daily rule.
* **The gate sees only the calls routed through it.**  A call the host
  never routes here is invisible, exactly as it is for every other ceiling
  in the runtime.
* **A quiet breaker means "no known amplification shape", never "no
  amplification".**
* **The loop breaker counts the same signature within one task.**  Two calls
  that alternate forever are not a loop, and neither are two tasks that
  happen to poll the same job.  That is deliberate: an alternating pattern
  is usually a legitimate fan-out, and a breaker that killed it would kill
  real work.
* **Bookkeeping ids are not part of a call.**  A poll that carries a fresh
  request id each time is the *same* call; counting it as a new one would
  blind the breaker to the very shape it exists to catch.  The ignored keys
  are a fixed, narrow list and the host may extend it.

House style: frozen dataclasses, no wall-clock, fail-closed configuration,
stdlib-only, version pin ``cost-circuit-breaker.v1``, schema pin
``northstar.cost-circuit-breaker.v1``, ``main()`` self-check.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any

#: Module version.
COST_CIRCUIT_BREAKER_VERSION = "cost-circuit-breaker.v1"

#: Schema pin for records produced by this module.
SCHEMA_PIN = "northstar.cost-circuit-breaker.v1"

#: The per-task hard budget was exceeded.
DENY_TASK_BUDGET = "deny:cost:task_budget"

#: The per-day hard budget was exceeded.
DENY_DAILY_BUDGET = "deny:cost:daily_budget"

#: Too many calls landed inside the rate-limit window.
DENY_RATE_LIMIT = "deny:cost:rate_limit"

#: The same call signature repeated past the threshold.
DENY_LOOP = "deny:cost:loop"

#: Every refusal kind this module can produce.
DENIAL_KINDS: tuple[str, ...] = (
    DENY_TASK_BUDGET,
    DENY_DAILY_BUDGET,
    DENY_RATE_LIMIT,
    DENY_LOOP,
)

#: Argument keys that are bookkeeping rather than part of the call.  A poll
#: that carries a fresh request id every time is the same call, and the
#: loop breaker has to be able to see that.
BOOKKEEPING_ARGUMENT_KEYS: tuple[str, ...] = (
    "call_id",
    "request_id",
    "correlation_id",
    "trace_id",
    "invocation_id",
)

#: The day key used when the caller supplies none: one bucket shared by
#: every task in the instance.
DEFAULT_DAY_KEY = ""


class CostBreakerConfigurationError(ValueError):
    """An invalid configuration. Raised at construction, never mid-run."""


def _is_number(value: Any) -> bool:
    """Is this a real number? ``bool`` is not, and neither is a string."""
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def _canonical(value: Any) -> str:
    """A stable string form of a tool argument.

    ``json.dumps`` with sorted keys, so two argument maps with the same
    entries in a different order give the same signature.  A value that is
    not JSON-serialisable falls back to ``repr``, which is stable within a
    process: the gate must never crash at the tool boundary, because a
    crash there is a denial of service by the breaker itself.
    """
    try:
        return json.dumps(value, sort_keys=True, default=repr, ensure_ascii=True)
    except (TypeError, ValueError):  # pragma: no cover - default=repr covers this
        return repr(value)


def _strip_bookkeeping(arguments: Any, ignored_keys: tuple[str, ...]) -> Any:
    """Drop the bookkeeping keys from an argument map.

    Only a mapping is touched; a list or a scalar has no keys to drop.  A
    value that is not a mapping is returned unchanged, so the signature of
    an exotic argument stays well defined.
    """
    if not isinstance(arguments, dict) or not ignored_keys:
        return arguments
    return {
        key: value
        for key, value in arguments.items()
        if key not in ignored_keys
    }


def call_signature(
    tool: str,
    arguments: Any = None,
    ignored_keys: tuple[str, ...] | None = None,
) -> str:
    """The signature of one call: the tool name and its arguments.

    The signature is what the loop breaker counts, so it must be the same
    for two calls that mean the same thing and different for two that do
    not.  The tool name is part of it, because the same arguments to two
    different tools are two different calls.  The bookkeeping keys in
    ``ignored_keys`` are dropped, because a fresh request id does not make
    a poll a different poll.
    """
    if ignored_keys is None:
        ignored_keys = BOOKKEEPING_ARGUMENT_KEYS
    return "%s:%s" % (str(tool), _canonical(_strip_bookkeeping(arguments, ignored_keys)))


@dataclass(frozen=True)
class CostDecision:
    """The verdict on one call, before it runs.

    ``allowed`` is the only thing a caller has to read.  When it is
    ``False``, ``denial_kind`` names the rule that fired and
    ``denial_reason`` says what to tell the model and the operator, so an
    audit reader can tell "the breaker tripped" from "the tool errored" --
    two failures that look identical in a transcript and mean opposite
    things.
    """

    allowed: bool
    denial_reason: str | None = None
    denial_kind: str = ""
    #: The estimated cost of the call, as declared by the caller.
    estimated_cost_usd: float = 0.0
    #: The task the call belongs to.
    task: str = ""
    #: The day key the call belongs to.
    day: str = ""

    def as_dict(self) -> dict[str, Any]:
        return {
            "allowed": self.allowed,
            "denial_reason": self.denial_reason,
            "denial_kind": self.denial_kind,
            "estimated_cost_usd": self.estimated_cost_usd,
            "task": self.task,
            "day": self.day,
        }


@dataclass
class CostCircuitBreaker:
    """The gate. One instance per host, shared by every task.

    The rules are checked in a fixed order, and the order is part of the
    contract:

    1. **task budget** -- the task's own ceiling;
    2. **daily budget** -- the day's ceiling, shared by every task in it;
    3. **rate limit** -- how many calls landed inside the window;
    4. **loop breaker** -- the same signature repeated past the threshold.

    The order matters because the reasons are what an operator reads: a
    wallet that is empty for the day says so, rather than blaming the
    shape of the last call.

    A ceiling of ``None`` is *off*, not *unlimited-but-checked*: there is
    no default budget, because a default budget is a policy choice this
    module must not make for the host.
    """

    #: The hard ceiling for one task, in USD. ``None`` means no ceiling.
    task_budget_usd: float | None = None
    #: The hard ceiling for one day, in USD, shared by every task in it.
    daily_budget_usd: float | None = None
    #: How many calls may land inside the rate-limit window. ``None`` is off.
    rate_limit_calls: int | None = None
    #: The window the rate limit is measured over, in the caller's seq units.
    rate_limit_window: int = 1
    #: How many times the same signature may repeat before the breaker
    #: trips. The floor is two: a threshold of one would refuse every
    #: call, including a legitimate one.
    loop_threshold: int | None = None
    #: Argument keys that are bookkeeping rather than part of the call.
    ignored_argument_keys: tuple[str, ...] = BOOKKEEPING_ARGUMENT_KEYS

    #: Spend booked against each task.
    task_spend: dict[str, float] = field(default_factory=dict, repr=False)
    #: Spend booked against each day.
    day_spend: dict[str, float] = field(default_factory=dict, repr=False)
    #: The calls that landed, as (seq, signature) pairs, for the rate limit.
    _window: list[tuple[int, str]] = field(default_factory=list, repr=False)
    #: The loop state per task: the last signature seen and its repeat count.
    _loop_state: dict[str, tuple[str, int]] = field(default_factory=dict, repr=False)
    #: Refusals, counted by kind.
    _refusals: dict[str, int] = field(default_factory=dict, repr=False)
    #: The calls that were allowed.
    _allowed: int = 0

    def __post_init__(self) -> None:
        if self.task_budget_usd is not None:
            if not _is_number(self.task_budget_usd):
                raise CostBreakerConfigurationError(
                    "task_budget_usd must be a number or None"
                )
            if self.task_budget_usd <= 0:
                raise CostBreakerConfigurationError(
                    "task_budget_usd must be positive when set"
                )
        if self.daily_budget_usd is not None:
            if not _is_number(self.daily_budget_usd):
                raise CostBreakerConfigurationError(
                    "daily_budget_usd must be a number or None"
                )
            if self.daily_budget_usd <= 0:
                raise CostBreakerConfigurationError(
                    "daily_budget_usd must be positive when set"
                )
        if self.rate_limit_calls is not None:
            if isinstance(self.rate_limit_calls, bool) or not isinstance(
                self.rate_limit_calls, int
            ):
                raise CostBreakerConfigurationError(
                    "rate_limit_calls must be an integer or None"
                )
            if self.rate_limit_calls < 1:
                raise CostBreakerConfigurationError(
                    "rate_limit_calls must be at least 1 when set"
                )
        if not _is_number(self.rate_limit_window) or self.rate_limit_window <= 0:
            raise CostBreakerConfigurationError(
                "rate_limit_window must be a positive number"
            )
        if self.loop_threshold is not None:
            if isinstance(self.loop_threshold, bool) or not isinstance(
                self.loop_threshold, int
            ):
                raise CostBreakerConfigurationError(
                    "loop_threshold must be an integer or None"
                )
            if self.loop_threshold < 2:
                raise CostBreakerConfigurationError(
                    "loop_threshold must be at least 2 when set: a threshold of one "
                    "would refuse every call, including a legitimate one"
                )
        if not isinstance(self.ignored_argument_keys, tuple):
            raise CostBreakerConfigurationError(
                "ignored_argument_keys must be a tuple of strings"
            )
        for key in self.ignored_argument_keys:
            if not isinstance(key, str):
                raise CostBreakerConfigurationError(
                    "ignored_argument_keys must be a tuple of strings"
                )

    # -- the rules ---------------------------------------------------------
    def check(
        self,
        tool: str,
        arguments: Any = None,
        *,
        cost_usd: float = 0.0,
        task: str = "",
        day: str | None = None,
        seq: int | None = None,
    ) -> CostDecision:
        """Decide whether one call may proceed. It runs BEFORE the call.

        ``cost_usd`` is the caller's *declared* estimate.  ``task`` scopes
        the task budget and the loop breaker.  ``day`` scopes the daily
        budget; when it is ``None`` every task in this instance shares one
        day bucket, which is the default because a per-task default would
        silently defeat the daily rule.  ``seq`` is the caller's
        monotonically increasing counter, used by the rate limit; when it
        is ``None`` the rate limit cannot be evaluated and the other rules
        still apply.
        """
        if not _is_number(cost_usd) or cost_usd < 0:
            raise CostBreakerConfigurationError(
                "cost_usd must be a non-negative number"
            )
        estimate = float(cost_usd)
        scope_day = DEFAULT_DAY_KEY if day is None else day

        # 1. the task's own ceiling.
        if self.task_budget_usd is not None:
            spent = self.task_spend.get(task, 0.0)
            if spent + estimate > self.task_budget_usd:
                return self._refuse(
                    DENY_TASK_BUDGET,
                    "the task's cost budget is exhausted: $%.6f is already spent of "
                    "$%.6f, and this call declares $%.6f more, so it was not made"
                    % (spent, self.task_budget_usd, estimate),
                    estimate,
                    task,
                    scope_day,
                )

        # 2. the day's ceiling, shared by every task in it.
        if self.daily_budget_usd is not None:
            spent = self.day_spend.get(scope_day, 0.0)
            if spent + estimate > self.daily_budget_usd:
                return self._refuse(
                    DENY_DAILY_BUDGET,
                    "the day's cost budget is exhausted: $%.6f is already spent of "
                    "$%.6f on %s, and this call declares $%.6f more, so it was not made"
                    % (spent, self.daily_budget_usd, scope_day, estimate),
                    estimate,
                    task,
                    scope_day,
                )

        # 3. the rate limit.
        if self.rate_limit_calls is not None and seq is not None:
            self._window = [
                item
                for item in self._window
                if item[0] > seq - self.rate_limit_window
            ]
            if len(self._window) >= self.rate_limit_calls:
                return self._refuse(
                    DENY_RATE_LIMIT,
                    "the tool boundary's rate limit was reached: %d call(s) already "
                    "landed in the last %d sequence unit(s), and the limit is %d, so "
                    "this call was not made"
                    % (len(self._window), self.rate_limit_window, self.rate_limit_calls),
                    estimate,
                    task,
                    scope_day,
                )

        # 4. the repeated-call breaker, counted within the task.
        signature = call_signature(tool, arguments, self.ignored_argument_keys)
        if self.loop_threshold is not None:
            last_signature, repeats = self._loop_state.get(task, ("", 0))
            if signature == last_signature:
                repeats += 1
            else:
                repeats = 1
            self._loop_state[task] = (signature, repeats)
            if repeats >= self.loop_threshold:
                return self._refuse(
                    DENY_LOOP,
                    "the same call repeated %d time(s) without changing: %s was not "
                    "called again. A call that repeats unchanged is either a loop or "
                    "a tool that is not making progress, and neither is worth the "
                    "cost of another attempt"
                    % (repeats, signature[:200]),
                    estimate,
                    task,
                    scope_day,
                )

        # Allowed: the call may proceed, and the spend is booked.
        self.task_spend[task] = self.task_spend.get(task, 0.0) + estimate
        self.day_spend[scope_day] = self.day_spend.get(scope_day, 0.0) + estimate
        if self.rate_limit_calls is not None and seq is not None:
            self._window.append((seq, signature))
        self._allowed += 1
        return CostDecision(
            allowed=True,
            denial_reason=None,
            denial_kind="",
            estimated_cost_usd=estimate,
            task=task,
            day=scope_day,
        )

    def _refuse(
        self,
        kind: str,
        reason: str,
        estimate: float,
        task: str,
        day: str,
    ) -> CostDecision:
        """Record a refusal and return it. A refusal spends nothing."""
        self._refusals[kind] = self._refusals.get(kind, 0) + 1
        return CostDecision(
            allowed=False,
            denial_reason=reason,
            denial_kind=kind,
            estimated_cost_usd=estimate,
            task=task,
            day=day,
        )

    # -- reporting ---------------------------------------------------------
    @property
    def refusals(self) -> int:
        """How many calls the breaker refused."""
        return sum(self._refusals.values())

    @property
    def allowed_calls(self) -> int:
        """How many calls the breaker let through."""
        return self._allowed

    @property
    def task_spent_usd(self) -> float:
        """The total booked against every task."""
        return float(sum(self.task_spend.values()))

    @property
    def day_spent_usd(self) -> float:
        """The total booked against every day."""
        return float(sum(self.day_spend.values()))

    def spent_for_task(self, task: str) -> float:
        """The spend booked against one task."""
        return float(self.task_spend.get(task, 0.0))

    def spent_for_day(self, day: str) -> float:
        """The spend booked against one day."""
        return float(self.day_spend.get(day, 0.0))

    def refusals_by_kind(self, kind: str) -> int:
        """How many refusals of one kind."""
        if kind not in DENIAL_KINDS:
            raise CostBreakerConfigurationError(
                "unknown denial kind %r; expected one of %s" % (kind, list(DENIAL_KINDS))
            )
        return int(self._refusals.get(kind, 0))

    def as_dict(self) -> dict[str, Any]:
        """The report a reader sees."""
        return {
            "version": COST_CIRCUIT_BREAKER_VERSION,
            "schema": SCHEMA_PIN,
            "task_budget_usd": self.task_budget_usd,
            "daily_budget_usd": self.daily_budget_usd,
            "rate_limit_calls": self.rate_limit_calls,
            "rate_limit_window": self.rate_limit_window,
            "loop_threshold": self.loop_threshold,
            "task_spent_usd": self.task_spent_usd,
            "day_spent_usd": self.day_spent_usd,
            "allowed": self._allowed,
            "refusals": self.refusals,
            "refusals_by_kind": dict(self._refusals),
            "tasks": dict(self.task_spend),
            "days": dict(self.day_spend),
        }


def main() -> None:
    """The self-check: the gate must refuse the shapes and allow the work."""
    breaker = CostCircuitBreaker(
        task_budget_usd=1.0,
        daily_budget_usd=2.0,
        rate_limit_calls=3,
        rate_limit_window=10,
        loop_threshold=3,
    )
    # A loop trips.
    assert breaker.check("poll", {"job": "j"}, cost_usd=0.0).allowed
    assert breaker.check("poll", {"job": "j"}, cost_usd=0.0).allowed
    assert not breaker.check("poll", {"job": "j"}, cost_usd=0.0).allowed
    assert breaker.refusals_by_kind(DENY_LOOP) == 1
    # The task budget refuses.
    spending = CostCircuitBreaker(task_budget_usd=0.5)
    spending.check("t", {"a": 1}, cost_usd=0.4)
    refused = spending.check("t", {"a": 2}, cost_usd=0.4)
    assert not refused.allowed and refused.denial_kind == DENY_TASK_BUDGET
    assert spending.task_spent_usd == 0.4
    # The daily budget refuses across tasks.
    daily = CostCircuitBreaker(daily_budget_usd=1.0)
    daily.check("t", {"a": 1}, cost_usd=0.6, task="t1", day="d")
    refused = daily.check("t", {"a": 2}, cost_usd=0.6, task="t2", day="d")
    assert not refused.allowed and refused.denial_kind == DENY_DAILY_BUDGET
    # The rate limit refuses.
    fast = CostCircuitBreaker(rate_limit_calls=2, rate_limit_window=5)
    fast.check("t", {"a": 1}, cost_usd=0.0, seq=0)
    fast.check("t", {"a": 2}, cost_usd=0.0, seq=1)
    refused = fast.check("t", {"a": 3}, cost_usd=0.0, seq=2)
    assert not refused.allowed and refused.denial_kind == DENY_RATE_LIMIT
    # A legitimate long task is not killed.
    good = CostCircuitBreaker(task_budget_usd=100.0, loop_threshold=5)
    for index in range(50):
        assert good.check("read", {"path": "/f%d" % index}, cost_usd=0.01).allowed
    assert good.refusals == 0
    print("cost-circuit-breaker OK")


__all__ = [
    "BOOKKEEPING_ARGUMENT_KEYS",
    "COST_CIRCUIT_BREAKER_VERSION",
    "CostBreakerConfigurationError",
    "CostCircuitBreaker",
    "CostDecision",
    "DENIAL_KINDS",
    "DENY_DAILY_BUDGET",
    "DENY_LOOP",
    "DENY_RATE_LIMIT",
    "DENY_TASK_BUDGET",
    "SCHEMA_PIN",
    "call_signature",
]


if __name__ == "__main__":
    main()
