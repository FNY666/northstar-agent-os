"""Proposal-to-commit witness: a non-effective candidate act, a single-use
witness, and a transitive-closure binding gate.

What this is
------------
A ``tool_use`` block is a *proposal*.  It is data that arrived from a
model, and in this runtime it may only ever become a **non-effective
candidate act**: a description of an act, with no effect behind it.  The
only thing that can turn a candidate act into an effect is a **trusted
sink**, and the trusted sink does not take a candidate act -- it takes a
**witness**.

A witness is issued by **qualification** and is bound to two things at once:

* the **canonical action** (tool, parameters, effect class, purpose), and
* the **authorisation-state projection** -- the digest of everything the
  authority said at the moment the witness was issued.

At **commit** the trusted sink recomputes that projection from the live
authority state and the live closure graph, compares it with the one the
witness carries, and only then consumes the witness -- exactly once.  So
the window between proposal and commit is not a hole: any change to the
authority state in that window makes the witness stale, and a stale witness
is refused.

The binding is to a **transitive closure**, not to a name
------------------------------------------------------------
The authorisation binds the *root* of a typed closure graph -- files,
packages, tools, models and services -- and the binding is to the
**digest** of that closure, recomputed at operation time.  This is what
makes "same name, same URL" insufficient: a service registered under an
unchanged name whose *deployment* changed has a different node digest, so
its closure root digest changes, so the witness no longer matches and the
commit is refused.  Binding to a name would let a redeployment inherit an
authorisation granted to the previous deployment.

"Schema-valid parameters are not capability"
---------------------------------------------
Qualification does not look at whether the parameters are well-formed.  It
looks at whether the requested tool is inside the authorised closure, and
whether the requested effect class is inside the effect ceiling, and
whether the purpose is the one the grant was issued for.  A perfectly
well-formed request for a tool the closure does not contain is refused.

Single-use, and where "once" is decided
---------------------------------------
The single-use point is **consumption at commit**, not issuance at
qualification.  A witness is consumed by the first commit *attempt*, and
the attempt is consumed whether or not the commit succeeds.  That is
deliberate: if the state changed between proposal and commit, the witness
must not be retryable against the new state, and a caller that retries
after a refusal must qualify again.  The cost is that a caller who
mistypes the action burns the witness; the benefit is that "consumed
exactly once" has one unambiguous meaning.

Honest scope
------------
* This module is a **model**.  It proves that a witness is bound to a
  canonical action and to an authorisation-state projection, and that a
  changed projection refuses the commit.  It does **not** prove
  exactly-once delivery to a real provider: the sink is a callable, and a
  callable that raises after performing the effect is a callable whose
  effect happened.  "At most once per witness" is what is proved; "exactly
  once across a crash" is not, and is not claimed.
* The closure graph is supplied by the caller.  Recomputing it at commit
  time re-reads what the caller gave the trusted sink; if the caller's
  graph is itself stale, the recomputation faithfully reports the stale
  graph.  The gate proves the *binding*, not the honesty of the graph.
* No provider, no network, no model call, no wall-clock: every time
  value is a caller-supplied integer, and every digest is
  ``sha256:``-prefixed hex over canonical JSON.

House style: frozen dataclasses, no wall-clock (caller-supplied ints),
fail-closed taxonomy, stdlib-only, ``sha256:`` digest pins, version/schema
pins, ``stdlib_only()`` + ``main()`` self-check.

Version pin: ``proposal-witness.v1``
Schema pin: ``northstar.proposal-witness.v1``
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field, replace
from typing import Any, Callable, Iterable, Mapping, Sequence

#: Module version pin.
PROPOSAL_WITNESS_VERSION = "proposal-witness.v1"

#: Schema pin carried by records and refusals.
SCHEMA_PIN = "northstar.proposal-witness.v1"

#: The typed closure kinds.  A node that names another kind is refused:
#: an unknown kind is not folded into a neighbour.
CLOSURE_KINDS: frozenset[str] = frozenset(
    {"file", "package", "tool", "model", "service"}
)

# -- refusal reasons (the closed vocabulary) --------------------------------

#: No authorisation is recorded for the grant id.
REASON_NO_GRANT = "no such grant"
#: The grant was revoked between qualification and commit.
REASON_REVOKED = "grant revoked"
#: The authority state that the witness was bound to is no longer the state.
REASON_STATE_CHANGED = "authorisation state changed"
#: The policy changed between qualification and commit.
REASON_POLICY_CHANGED = "policy changed"
#: The grant itself changed between qualification and commit.
REASON_GRANT_CHANGED = "grant changed"
#: The grant's validity window changed between qualification and commit.
REASON_VALIDITY_CHANGED = "validity window changed"
#: The closure the witness was bound to no longer hashes the same.
REASON_CLOSURE_DRIFT = "closure drifted"
#: The requested effect class is outside the grant's effect ceiling.
REASON_EFFECT_NOT_CEILING = "effect not within the ceiling"
#: The requested purpose is not the one the grant was issued for.
REASON_PURPOSE_MISMATCH = "purpose does not match the grant"
#: The requested tool is not inside the authorised closure.
REASON_TOOL_NOT_IN_CLOSURE = "tool is not in the authorised closure"
#: The grant is not valid at this instant.
REASON_NOT_YET_VALID = "grant is not yet valid"
REASON_EXPIRED_GRANT = "grant has expired"
#: The witness's own validity window has closed.
REASON_WITNESS_EXPIRED = "witness has expired"
#: The witness was already consumed by an earlier commit attempt.
REASON_ALREADY_CONSUMED = "witness already consumed"
#: The action presented at commit is not the action the witness was issued for.
REASON_ACTION_MISMATCH = "action does not match the witness"
#: The closure graph could not be walked (missing node, or a cycle).
REASON_CLOSURE_UNREADABLE = "closure could not be computed"
#: The caller presented something that is not a witness / not an action.
REASON_MALFORMED = "malformed witness or action"

#: Every refusal reason this module can produce.
REFUSAL_REASONS: frozenset[str] = frozenset(
    {
        REASON_NO_GRANT,
        REASON_REVOKED,
        REASON_STATE_CHANGED,
        REASON_POLICY_CHANGED,
        REASON_GRANT_CHANGED,
        REASON_VALIDITY_CHANGED,
        REASON_CLOSURE_DRIFT,
        REASON_EFFECT_NOT_CEILING,
        REASON_PURPOSE_MISMATCH,
        REASON_TOOL_NOT_IN_CLOSURE,
        REASON_NOT_YET_VALID,
        REASON_EXPIRED_GRANT,
        REASON_WITNESS_EXPIRED,
        REASON_ALREADY_CONSUMED,
        REASON_ACTION_MISMATCH,
        REASON_CLOSURE_UNREADABLE,
        REASON_MALFORMED,
    }
)


class ProposalWitnessError(Exception):
    """Raised for malformed inputs; a refusal is returned, never raised."""


class ClosureError(ProposalWitnessError):
    """Raised when a closure graph is malformed or cannot be walked."""


class CandidateError(ProposalWitnessError):
    """Raised when a tool_use block cannot be read as a candidate act."""


class WitnessRefused(Exception):
    """Raised by the sink adapter when a commit is refused.

    The refusal itself is carried on the exception, so a caller that wraps
    the sink in a generic handler still sees *why*.
    """

    def __init__(self, outcome: "CommitOutcome") -> None:
        self.outcome = outcome
        super().__init__(f"{outcome.reason}: {outcome.detail}")


# -- digests and canonical encoding ----------------------------------------


def _canonical(value: Any) -> str:
    """Canonical JSON: sorted keys, compact separators, ASCII-safe."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def _sha256_hex(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def _digest_of(value: Any) -> str:
    return _sha256_hex(_canonical(value).encode("utf-8"))


# -- the typed closure graph -----------------------------------------------


@dataclass(frozen=True)
class ClosureNode:
    """One node of the typed closure graph.

    Attributes:
        kind: one of :data:`CLOSURE_KINDS`.
        name: the node's identity -- a path, a package name, a tool name,
            a model id, or a service URL.
        digest: the node's **deployment** digest.  For a service this is
            the digest of what is actually deployed, not of the name: two
            deployments behind one name have two digests.
        children: the names of the nodes this one reaches.
    """

    kind: str
    name: str
    digest: str
    children: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if not isinstance(self.kind, str) or self.kind not in CLOSURE_KINDS:
            raise ClosureError(
                f"closure node kind {self.kind!r} is outside {sorted(CLOSURE_KINDS)}"
            )
        if not isinstance(self.name, str) or not self.name:
            raise ClosureError("closure node name must be a non-empty str")
        if not isinstance(self.digest, str) or not self.digest:
            raise ClosureError("closure node digest must be a non-empty str")
        object.__setattr__(self, "children", tuple(self.children))


@dataclass(frozen=True)
class ClosureGraph:
    """A typed graph of files, packages, tools, models and services.

    The graph is **immutable**; deployment drift is expressed by installing
    a different graph in the registry, not by mutating this one.
    """

    nodes: tuple[ClosureNode, ...]
    root: str
    index: Mapping[str, ClosureNode] = field(
        init=False, repr=False, compare=False, default_factory=dict
    )

    def __post_init__(self) -> None:
        index: dict[str, ClosureNode] = {}
        for node in self.nodes:
            if not isinstance(node, ClosureNode):
                raise ClosureError(
                    f"closure nodes must be ClosureNode instances, got "
                    f"{type(node).__name__}"
                )
            if node.name in index:
                raise ClosureError(f"duplicate closure node {node.name!r}")
            index[node.name] = node
        if not isinstance(self.root, str) or self.root not in index:
            raise ClosureError("the closure root must name a node in the graph")
        object.__setattr__(self, "nodes", tuple(self.nodes))
        object.__setattr__(self, "index", dict(index))

    def node(self, name: str) -> ClosureNode:
        """The node with this name.

        Raises:
            ClosureError: the graph does not contain the name.
        """
        try:
            return self.index[name]
        except KeyError:
            raise ClosureError(f"closure node {name!r} is missing") from None

    def digest_of(self, name: str) -> str:
        """The digest of the closure rooted at ``name``.

        The digest covers the node's own kind, name and deployment digest
        and, recursively, the digests of its children.  A change anywhere
        in the reachable set changes the digest.

        Raises:
            ClosureError: a node is missing, or the graph contains a cycle.
        """
        return self._digest_of(name, {}, set())

    def _digest_of(
        self, name: str, memo: dict[str, str], stack: set[str]
    ) -> str:
        if name in memo:
            return memo[name]
        if name in stack:
            raise ClosureError(f"closure contains a cycle at {name!r}")
        node = self.node(name)
        stack.add(name)
        try:
            child_digests = tuple(
                self._digest_of(child, memo, stack) for child in sorted(node.children)
            )
        finally:
            stack.discard(name)
        digest = _digest_of(
            {
                "kind": node.kind,
                "name": node.name,
                "digest": node.digest,
                "children": list(child_digests),
            }
        )
        memo[name] = digest
        return digest

    def root_digest(self) -> str:
        """The digest of the closure rooted at :attr:`root`."""
        return self.digest_of(self.root)

    def reaches(self, root: str, target: str) -> bool:
        """Whether ``target`` is inside the closure rooted at ``root``."""
        seen: set[str] = set()
        pending = [root]
        while pending:
            current = pending.pop()
            if current in seen:
                continue
            seen.add(current)
            if current == target:
                return True
            try:
                node = self.node(current)
            except ClosureError:
                raise
            pending.extend(node.children)
        return False


class ClosureRegistry:
    """The live closure graph, as the trusted sink sees it.

    A redeployment is expressed by :meth:`install`: the registry holds the
    *current* graph, and the sink recomputes the binding from it at commit
    time.
    """

    def __init__(self, graph: ClosureGraph) -> None:
        if not isinstance(graph, ClosureGraph):
            raise ClosureError("the closure registry needs a ClosureGraph")
        self._graph = graph

    def current(self) -> ClosureGraph:
        """The graph in force right now."""
        return self._graph

    def install(self, graph: ClosureGraph) -> None:
        """Install a new graph (a redeployment, or a rollback)."""
        if not isinstance(graph, ClosureGraph):
            raise ClosureError("the closure registry needs a ClosureGraph")
        self._graph = graph


# -- the action -------------------------------------------------------------


@dataclass(frozen=True)
class Action:
    """A canonical action: what would happen, in a form that can be bound.

    Attributes:
        tool: the tool the act would invoke.
        params_json: the canonical JSON encoding of the parameters.
        effect: the **effect class** the act belongs to -- the thing the
            authorisation's effect ceiling is written against.
        purpose: why the act is being done; the grant names one purpose.
    """

    tool: str
    params_json: str
    effect: str
    purpose: str

    def __post_init__(self) -> None:
        for name in ("tool", "effect", "purpose"):
            value = getattr(self, name)
            if not isinstance(value, str) or not value:
                raise ProposalWitnessError(f"action {name} must be a non-empty str")
        if not isinstance(self.params_json, str):
            raise ProposalWitnessError("action params_json must be a str")

    @classmethod
    def of(
        cls, *, tool: str, params: Mapping[str, Any], effect: str, purpose: str
    ) -> "Action":
        """Build an action from a parameter mapping.

        The parameters are canonicalised here, so two equal parameter
        mappings always produce the same action -- and a different
        parameter mapping never produces the same action.
        """
        if not isinstance(params, Mapping):
            raise ProposalWitnessError("action params must be a mapping")
        return cls(
            tool=tool,
            params_json=_canonical(dict(params)),
            effect=effect,
            purpose=purpose,
        )

    def canonical(self) -> str:
        """The canonical encoding of the whole action."""
        return _canonical(
            {
                "tool": self.tool,
                "params": self.params_json,
                "effect": self.effect,
                "purpose": self.purpose,
            }
        )

    def digest(self) -> str:
        """The digest the witness binds to."""
        return _digest_of(self.canonical())


@dataclass(frozen=True)
class CandidateAct:
    """A proposal, with no effect behind it.

    A candidate act is what a ``tool_use`` block becomes.  It names the
    action and the grant it asks for; it carries no authority, and
    creating one touches no sink.
    """

    action: Action
    grant_id: str

    def __post_init__(self) -> None:
        if not isinstance(self.action, Action):
            raise ProposalWitnessError("a candidate act must carry an Action")
        if not isinstance(self.grant_id, str) or not self.grant_id:
            raise ProposalWitnessError("a candidate act must name a grant")


def candidate_from_tool_use(
    block: Mapping[str, Any], *, effect: str, purpose: str, grant_id: str
) -> CandidateAct:
    """Read a ``tool_use`` block as a **non-effective** candidate act.

    The block is data that came from a model.  Reading it produces a
    description and nothing else: there is no path from this function to
    an effect sink.

    Raises:
        CandidateError: the block is not a readable ``tool_use``.
    """
    if not isinstance(block, Mapping):
        raise CandidateError("a tool_use block must be a mapping")
    if block.get("type") != "tool_use":
        raise CandidateError("not a tool_use block")
    tool = block.get("name")
    if not isinstance(tool, str) or not tool:
        raise CandidateError("a tool_use block must name a tool")
    params = block.get("input", {})
    if params is None:
        params = {}
    if not isinstance(params, Mapping):
        raise CandidateError("a tool_use block's input must be a mapping")
    return CandidateAct(
        action=Action.of(tool=tool, params=params, effect=effect, purpose=purpose),
        grant_id=grant_id,
    )


# -- the authorisation and its projection -----------------------------------


@dataclass(frozen=True)
class Authorisation:
    """What an authority granted, and to what.

    Attributes:
        grant_id: the grant's identity.
        closure_root: the **name** of the closure node the grant binds to.
        effect_ceiling: the effect classes this grant may reach.
        purpose: the purpose this grant was issued for.
        valid_from: the first instant the grant covers.
        valid_until: the last instant the grant covers.
        epoch: the authority epoch the grant was issued under.
        constraints: the authority's own extra conditions on this grant, as
            sorted ``(name, value)`` pairs.  These are **not** modelled by
            the gate's named checks -- the gate does not know what
            ``rate_limit`` or ``audit_required`` mean -- but they are part
            of the authorisation state, so a change to them changes the
            state the witness was bound to.
    """

    grant_id: str
    closure_root: str
    effect_ceiling: frozenset[str]
    purpose: str
    valid_from: int
    valid_until: int
    epoch: int = 1
    constraints: tuple[tuple[str, str], ...] = ()

    def __post_init__(self) -> None:
        if not isinstance(self.grant_id, str) or not self.grant_id:
            raise ProposalWitnessError("a grant must have an id")
        if not isinstance(self.closure_root, str) or not self.closure_root:
            raise ProposalWitnessError("a grant must name a closure root")
        if not isinstance(self.purpose, str) or not self.purpose:
            raise ProposalWitnessError("a grant must name a purpose")
        ceiling = frozenset(self.effect_ceiling)
        if not ceiling:
            raise ProposalWitnessError("a grant must have a non-empty effect ceiling")
        for effect in ceiling:
            if not isinstance(effect, str) or not effect:
                raise ProposalWitnessError("effect classes must be non-empty str")
        if not isinstance(self.valid_from, int) or not isinstance(self.valid_until, int):
            raise ProposalWitnessError("a grant's validity must be given as ints")
        if self.valid_from > self.valid_until:
            raise ProposalWitnessError("a grant cannot be valid backwards")
        pairs = tuple((str(k), str(v)) for k, v in self.constraints)
        if tuple(sorted(pairs)) != pairs:
            raise ProposalWitnessError("grant constraints must be sorted")
        object.__setattr__(self, "effect_ceiling", ceiling)
        object.__setattr__(self, "constraints", pairs)


@dataclass(frozen=True)
class Projection:
    """The authorisation-state projection: everything the authority said.

    The projection is recomputed from the live authority state and the
    live closure graph at commit time, and compared with the digest the
    witness carries.  A difference in **any** field refuses the commit.
    """

    grant_id: str
    closure_digest: str
    effect_ceiling: tuple[str, ...]
    purpose: str
    valid_from: int
    valid_until: int
    grant_epoch: int
    policy_epoch: int
    revoked: bool
    policy_digest: str
    constraints: tuple[tuple[str, str], ...] = ()

    def digest(self) -> str:
        """The digest of the fields **no named check owns**.

        Every other field of the projection is compared one by one at
        commit time, so that a refusal can name the field that changed.
        This digest covers the remainder -- the authority's own
        constraints -- so that a change to a field the gate does not
        model still refuses the commit.

        The digest deliberately does **not** re-cover the named fields.
        Covering a field twice is how a check becomes untested: the
        mutant that removes the digest's copy of a field would survive,
        because the named check still refuses, and the mutant that
        removes the named check would be covered by the digest.  Each
        field is owned by exactly one check, so each check is
        load-bearing.
        """
        return _digest_of(
            {
                "constraints": [list(pair) for pair in self.constraints],
            }
        )


class Authority:
    """The live authority state: grants, revocations, epochs, policy.

    Everything that can change between proposal and commit lives here, so
    that "the state changed" has one address and the commit-time
    recomputation reads it from one place.
    """

    def __init__(
        self,
        grants: Mapping[str, Authorisation] | None = None,
        *,
        epoch: int = 1,
        policy_digest: str = "",
    ) -> None:
        self._grants: dict[str, Authorisation] = {}
        for grant_id, grant in (grants or {}).items():
            if not isinstance(grant, Authorisation):
                raise ProposalWitnessError("grants must be Authorisation instances")
            self._grants[grant_id] = grant
        self._epoch = int(epoch)
        self._policy_digest = policy_digest
        self._revoked: set[str] = set()

    def grant(self, grant_id: str) -> Authorisation | None:
        """The grant with this id, or ``None``."""
        return self._grants.get(grant_id)

    def grants(self) -> tuple[str, ...]:
        """The ids of every recorded grant, sorted."""
        return tuple(sorted(self._grants))

    def revoke(self, grant_id: str) -> bool:
        """Revoke a grant.  Returns whether it was live."""
        if grant_id not in self._grants:
            return False
        self._revoked.add(grant_id)
        return True

    def unrevoke(self, grant_id: str) -> bool:
        """Un-revoke a grant (the authority changed its mind)."""
        if grant_id not in self._revoked:
            return False
        self._revoked.discard(grant_id)
        return True

    def revoked(self) -> frozenset[str]:
        """The ids of every revoked grant."""
        return frozenset(self._revoked)

    @property
    def epoch(self) -> int:
        """The current policy epoch."""
        return self._epoch

    def set_epoch(self, epoch: int) -> None:
        """Move to a new policy epoch.  A policy change is an epoch move."""
        if not isinstance(epoch, int):
            raise ProposalWitnessError("the policy epoch must be an int")
        self._epoch = epoch

    @property
    def policy_digest(self) -> str:
        """The digest of the policy in force."""
        return self._policy_digest

    def set_policy_digest(self, digest: str) -> None:
        """Replace the policy digest.  A policy change is also this."""
        if not isinstance(digest, str):
            raise ProposalWitnessError("the policy digest must be a str")
        self._policy_digest = digest

    def projection(self, grant_id: str, graph: ClosureGraph) -> Projection | None:
        """The **live** projection for this grant, or ``None`` if unknown.

        The closure digest is recomputed from the graph supplied here, so
        a caller that passes the *current* graph gets the current binding.

        The projection's fields are the authority state the witness is
        bound to.  The *digest* over those fields is a convenience, not a
        control: the commit path compares each field on its own, so that
        a refusal names the field that changed.  A digest comparison
        alone would be a single check that stands in for many, and a
        mutant that removed it would leave every named check untouched.
        """
        grant = self._grants.get(grant_id)
        if grant is None:
            return None
        try:
            closure_digest = graph.digest_of(grant.closure_root)
        except ClosureError:
            return None
        return Projection(
            grant_id=grant_id,
            closure_digest=closure_digest,
            effect_ceiling=tuple(sorted(grant.effect_ceiling)),
            purpose=grant.purpose,
            valid_from=grant.valid_from,
            valid_until=grant.valid_until,
            grant_epoch=grant.epoch,
            policy_epoch=self._epoch,
            revoked=grant_id in self._revoked,
            policy_digest=self._policy_digest,
            constraints=grant.constraints,
        )


# -- the witness ------------------------------------------------------------


@dataclass(frozen=True)
class Witness:
    """A single-use binding to a canonical action and an authority state.

    The witness carries the projection's *fields* as well as its digest, so
    that a refusal can say **which** field changed instead of only that
    something did.
    """

    witness_id: str
    grant_id: str
    action_digest: str
    projection_digest: str
    closure_digest: str
    effect_ceiling: tuple[str, ...]
    purpose: str
    valid_from: int
    valid_until: int
    grant_epoch: int
    policy_epoch: int
    policy_digest: str
    issued_at: int
    expires_at: int
    constraints: tuple[tuple[str, str], ...] = ()
    revoked: bool = False

    def __post_init__(self) -> None:
        if not isinstance(self.witness_id, str) or not self.witness_id:
            raise ProposalWitnessError("a witness must have an id")
        if not isinstance(self.grant_id, str) or not self.grant_id:
            raise ProposalWitnessError("a witness must name a grant")


class WitnessLedger:
    """The issued witnesses, and the ones already consumed.

    The ledger is the single-use bookkeeping: a witness id can be consumed
    once, and the second attempt is refused.
    """

    def __init__(self) -> None:
        self._witnesses: dict[str, Witness] = {}
        self._consumed: set[str] = set()
        self._sequence = 0

    def next_sequence(self) -> int:
        """The next issuance number (part of the witness id)."""
        self._sequence += 1
        return self._sequence

    def issue(self, witness: Witness) -> Witness:
        """Record a newly issued witness."""
        if not isinstance(witness, Witness):
            raise ProposalWitnessError("only a Witness can be issued")
        if witness.witness_id in self._witnesses:
            raise ProposalWitnessError("witness id collision")
        self._witnesses[witness.witness_id] = witness
        return witness

    def get(self, witness_id: str) -> Witness | None:
        """The witness with this id, or ``None``."""
        return self._witnesses.get(witness_id)

    def consume(self, witness_id: str) -> bool:
        """Consume a witness.  Returns whether this call was the one."""
        if witness_id not in self._witnesses:
            return False
        if witness_id in self._consumed:
            return False
        self._consumed.add(witness_id)
        return True

    def is_consumed(self, witness_id: str) -> bool:
        """Whether this witness has been consumed."""
        return witness_id in self._consumed

    def issued(self) -> tuple[str, ...]:
        """The ids of every issued witness, sorted."""
        return tuple(sorted(self._witnesses))

    def consumed(self) -> frozenset[str]:
        """The ids of every consumed witness."""
        return frozenset(self._consumed)


# -- qualification and commit ----------------------------------------------


@dataclass(frozen=True)
class Refusal:
    """A refusal: a reason from the closed vocabulary, and a detail."""

    reason: str
    detail: str = ""

    def __bool__(self) -> bool:
        return False

    def as_dict(self) -> dict[str, Any]:
        return {"reason": self.reason, "detail": self.detail}


@dataclass(frozen=True)
class CommitOutcome:
    """The result of a commit attempt.

    ``executed`` is the claim that matters: it is ``True`` only when the
    sink was called and the act took effect.
    """

    ok: bool
    executed: bool
    reason: str
    detail: str = ""

    def __bool__(self) -> bool:
        return self.ok

    def as_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "executed": self.executed,
            "reason": self.reason,
            "detail": self.detail,
        }


def qualify(
    action: Action,
    grant_id: str,
    *,
    authority: Authority,
    registry: ClosureRegistry,
    ledger: WitnessLedger,
    now: int,
    ttl_seconds: int = 60,
) -> Witness | Refusal:
    """Qualify an action into a single-use witness.

    Qualification checks the **authorisation**, not the parameters: the
    requested tool must be inside the authorised closure, the requested
    effect class must be inside the effect ceiling, and the purpose must
    be the grant's purpose.  A schema-valid request for a tool outside the
    closure is refused.

    The witness binds the canonical action's digest and the live
    authorisation-state projection's digest.

    Returns:
        A :class:`Witness` on success, a :class:`Refusal` otherwise.  This
        function never raises for a policy outcome.
    """
    if not isinstance(action, Action):
        return Refusal(REASON_MALFORMED, "action must be an Action")
    if not isinstance(grant_id, str) or not grant_id:
        return Refusal(REASON_MALFORMED, "grant_id must be a non-empty str")
    if not isinstance(now, int):
        return Refusal(REASON_MALFORMED, "now must be an int")
    if not isinstance(ttl_seconds, int) or ttl_seconds <= 0:
        return Refusal(REASON_MALFORMED, "ttl_seconds must be a positive int")

    grant = authority.grant(grant_id)
    if grant is None:
        return Refusal(REASON_NO_GRANT, grant_id)
    if grant_id in authority.revoked():
        return Refusal(REASON_REVOKED, grant_id)
    if now < grant.valid_from:
        return Refusal(REASON_NOT_YET_VALID, f"valid from {grant.valid_from}")
    if now > grant.valid_until:
        return Refusal(REASON_EXPIRED_GRANT, f"valid until {grant.valid_until}")

    graph = registry.current()
    try:
        closure_digest = graph.digest_of(grant.closure_root)
    except ClosureError as error:
        return Refusal(REASON_CLOSURE_UNREADABLE, str(error))

    if action.effect not in grant.effect_ceiling:
        return Refusal(
            REASON_EFFECT_NOT_CEILING,
            f"{action.effect!r} not in {sorted(grant.effect_ceiling)}",
        )
    if action.purpose != grant.purpose:
        return Refusal(
            REASON_PURPOSE_MISMATCH,
            f"{action.purpose!r} != {grant.purpose!r}",
        )
    try:
        inside = graph.reaches(grant.closure_root, action.tool)
    except ClosureError as error:
        return Refusal(REASON_CLOSURE_UNREADABLE, str(error))
    if not inside:
        return Refusal(REASON_TOOL_NOT_IN_CLOSURE, action.tool)

    projection = authority.projection(grant_id, graph)
    if projection is None:
        return Refusal(REASON_CLOSURE_UNREADABLE, "projection could not be computed")

    action_digest = action.digest()
    sequence = ledger.next_sequence()
    witness_id = _digest_of(
        {
            "action": action_digest,
            "projection": projection.digest(),
            "issued_at": now,
            "sequence": sequence,
        }
    )
    witness = Witness(
        witness_id=witness_id,
        grant_id=grant_id,
        action_digest=action_digest,
        projection_digest=projection.digest(),
        closure_digest=closure_digest,
        effect_ceiling=projection.effect_ceiling,
        purpose=projection.purpose,
        valid_from=projection.valid_from,
        valid_until=projection.valid_until,
        grant_epoch=projection.grant_epoch,
        policy_epoch=projection.policy_epoch,
        policy_digest=projection.policy_digest,
        issued_at=now,
        expires_at=now + ttl_seconds,
        constraints=projection.constraints,
        revoked=projection.revoked,
    )
    ledger.issue(witness)
    return witness


class TrustedSink:
    """The only place an effect can happen, and the only place a witness dies.

    The sink owns the effect callable.  :meth:`commit` is the whole
    contract: recompute the projection, compare it with the witness, and
    consume the witness exactly once.
    """

    def __init__(
        self,
        sink: Callable[[Any], Any],
        *,
        authority: Authority,
        registry: ClosureRegistry,
        ledger: WitnessLedger,
    ) -> None:
        if not callable(sink):
            raise ProposalWitnessError("the effect sink must be callable")
        self._sink = sink
        self._authority = authority
        self._registry = registry
        self._ledger = ledger

    def commit(
        self, witness: Witness, action: Action, *, now: int, payload: Any = None
    ) -> CommitOutcome:
        """Commit a witnessed action.

        The order of the checks is the order of the refusals that matter:

        1. the witness must exist and must not have been consumed;
        2. the witness is **consumed** -- this attempt is the one;
        3. the action must be the action the witness was issued for;
        4. the witness must still be inside its own validity window;
        5. the closure must not have drifted;
        6. the authority state must be exactly the state the witness was
           issued against;
        7. the effect must be inside the ceiling, the purpose must match,
           and the grant must be valid now.

        A refusal at any step means the sink was **not** called.
        """
        if not isinstance(witness, Witness) or not isinstance(action, Action):
            return CommitOutcome(False, False, REASON_MALFORMED)
        if not isinstance(now, int):
            return CommitOutcome(False, False, REASON_MALFORMED)

        known = self._ledger.get(witness.witness_id)
        if known is None:
            return CommitOutcome(
                False, False, REASON_MALFORMED, "no such witness"
            )
        if self._ledger.is_consumed(witness.witness_id):
            return CommitOutcome(
                False, False, REASON_ALREADY_CONSUMED, witness.witness_id
            )
        # Consumed now: this attempt is the one, whatever it decides.
        self._ledger.consume(witness.witness_id)

        if known.action_digest != action.digest():
            return CommitOutcome(
                False, False, REASON_ACTION_MISMATCH, action.tool
            )
        if now > known.expires_at:
            return CommitOutcome(
                False, False, REASON_WITNESS_EXPIRED, str(known.expires_at)
            )

        graph = self._registry.current()
        try:
            live_closure_digest = graph.digest_of(
                self._authority.grant(witness.grant_id).closure_root
                if self._authority.grant(witness.grant_id)
                else ""
            )
        except ClosureError as error:
            return CommitOutcome(False, False, REASON_CLOSURE_UNREADABLE, str(error))
        if live_closure_digest != known.closure_digest:
            return CommitOutcome(
                False,
                False,
                REASON_CLOSURE_DRIFT,
                f"{known.closure_digest} -> {live_closure_digest}",
            )

        projection = self._authority.projection(witness.grant_id, graph)
        if projection is None:
            return CommitOutcome(
                False, False, REASON_NO_GRANT, witness.grant_id
            )

        # Each check owns exactly one field of the projection: the witness
        # carries the field it was issued under, and the live projection
        # carries the field that is in force now.  A field is owned by
        # ONE check, never by two -- a check that stands in for a
        # neighbour is a check that cannot be tested: the mutant that
        # removes either copy would survive, because the other still
        # refuses.
        #
        # There is deliberately no "is the action's effect still inside
        # the ceiling" check here: the action digest comparison above
        # already proves the action is the one that was qualified, and
        # qualification refused an effect outside the ceiling.  The
        # ceiling comparison below is what catches the ceiling NARROWING
        # under a still-valid action.  The mutant harness found the
        # redundant branch: it was unreachable, so it was removed rather
        # than kept as a decoration.
        if projection.revoked != known.revoked:
            return CommitOutcome(
                False, False, REASON_REVOKED, witness.grant_id
            )
        if projection.effect_ceiling != known.effect_ceiling:
            return CommitOutcome(
                False,
                False,
                REASON_EFFECT_NOT_CEILING,
                f"{list(known.effect_ceiling)} -> {list(projection.effect_ceiling)}",
            )
        if projection.purpose != known.purpose:
            return CommitOutcome(
                False,
                False,
                REASON_PURPOSE_MISMATCH,
                f"{known.purpose} -> {projection.purpose}",
            )
        if now < projection.valid_from:
            return CommitOutcome(
                False, False, REASON_NOT_YET_VALID, str(projection.valid_from)
            )
        if now > projection.valid_until:
            return CommitOutcome(
                False, False, REASON_EXPIRED_GRANT, str(projection.valid_until)
            )
        if projection.policy_epoch != known.policy_epoch:
            return CommitOutcome(
                False,
                False,
                REASON_POLICY_CHANGED,
                f"policy epoch {known.policy_epoch} -> {projection.policy_epoch}",
            )
        if projection.policy_digest != known.policy_digest:
            return CommitOutcome(
                False,
                False,
                REASON_POLICY_CHANGED,
                f"policy digest {known.policy_digest} -> {projection.policy_digest}",
            )
        if projection.grant_epoch != known.grant_epoch:
            return CommitOutcome(
                False,
                False,
                REASON_GRANT_CHANGED,
                f"grant epoch {known.grant_epoch} -> {projection.grant_epoch}",
            )
        if projection.valid_from != known.valid_from:
            return CommitOutcome(
                False,
                False,
                REASON_VALIDITY_CHANGED,
                f"valid from {known.valid_from} -> {projection.valid_from}",
            )
        if projection.valid_until != known.valid_until:
            return CommitOutcome(
                False,
                False,
                REASON_VALIDITY_CHANGED,
                f"valid until {known.valid_until} -> {projection.valid_until}",
            )
        # The validity window, the ceiling, the purpose and the grant
        # identity are each compared on their own.  The digest is a
        # **belt** on top of those braces: it is the only check that
        # catches a state change no named field covers.
        if projection.digest() != known.projection_digest:
            return CommitOutcome(
                False,
                False,
                REASON_STATE_CHANGED,
                self._state_delta(known, projection),
            )

        try:
            result = self._sink(action if payload is None else payload)
        except Exception as error:  # noqa: BLE001 - the failure is reported
            return CommitOutcome(
                False, False, "effect failed", f"{type(error).__name__}: {error}"
            )
        return CommitOutcome(
            True, True, "ok", "ok" if result is None else str(result)
        )

    @staticmethod
    def _state_delta(witness: Witness, projection: Projection) -> str:
        """Name the field that changed, so the refusal is actionable."""
        if projection.revoked:
            return "revoked"
        if projection.policy_epoch != witness.policy_epoch:
            return f"policy epoch {witness.policy_epoch} -> {projection.policy_epoch}"
        if projection.grant_epoch != witness.grant_epoch:
            return f"grant epoch {witness.grant_epoch} -> {projection.grant_epoch}"
        if projection.policy_digest != witness.policy_digest:
            return "policy digest changed"
        if projection.effect_ceiling != witness.effect_ceiling:
            return f"ceiling {list(witness.effect_ceiling)} -> {list(projection.effect_ceiling)}"
        if projection.purpose != witness.purpose:
            return "purpose changed"
        if projection.valid_from != witness.valid_from or (
            projection.valid_until != witness.valid_until
        ):
            return "validity window changed"
        if projection.closure_digest != witness.closure_digest:
            return "closure digest changed"
        return "authorisation state changed"


# -- the wiring onto the existing effect path -------------------------------


class WitnessGate:
    """Qualification and commit, for a caller that already has a path.

    The gate is the adapter between the witness rules and an existing
    effect pipeline.  ``qualify`` is called where the pipeline validates a
    candidate; ``sink`` is the effect sink it dispatches to.

    The gate is deliberately thin: it holds the pending witnesses, keyed
    by the pipeline's own idempotency key, and it refuses a dispatch that
    has no witness.
    """

    def __init__(
        self,
        *,
        authority: Authority,
        registry: ClosureRegistry,
        ledger: WitnessLedger,
        action_of: Callable[[Any], Action],
        ttl_seconds: int = 60,
    ) -> None:
        if not callable(action_of):
            raise ProposalWitnessError("action_of must be callable")
        self._authority = authority
        self._registry = registry
        self._ledger = ledger
        self._action_of = action_of
        self._ttl = ttl_seconds
        self._pending: dict[str, Witness | Refusal] = {}
        self._trusted = TrustedSink(
            self._execute, authority=authority, registry=registry, ledger=ledger
        )

    def qualify(self, key: str, action: Action, grant_id: str, *, now: int):
        """Qualify an action for a pipeline key.

        Returns the :class:`Witness`, or the :class:`Refusal`.
        """
        existing = self._pending.get(key)
        if isinstance(existing, Witness):
            return existing
        outcome = qualify(
            action,
            grant_id,
            authority=self._authority,
            registry=self._registry,
            ledger=self._ledger,
            now=now,
            ttl_seconds=self._ttl,
        )
        self._pending[key] = outcome
        return outcome

    def commit(self, key: str, action: Action, *, now: int) -> CommitOutcome:
        """Commit a qualified action."""
        witness = self._pending.pop(key, None)
        if witness is None:
            return CommitOutcome(
                False, False, REASON_MALFORMED, f"no witness for {key!r}"
            )
        if isinstance(witness, Refusal):
            return CommitOutcome(False, False, witness.reason, witness.detail)
        return self._trusted.commit(witness, action, now=now)

    def sink(self, key: str, action: Action, *, now: int) -> Any:
        """The effect-sink callable: commit, or raise :class:`WitnessRefused`.

        The raise is deliberate.  A pipeline that treats a returned value as
        success would record a refused commit as an executed one, so the
        refusal is raised and the pipeline records the failure.
        """
        outcome = self.commit(key, action, now=now)
        if not outcome.executed:
            raise WitnessRefused(outcome)
        return outcome.detail

    def _execute(self, payload: Any) -> str:
        return "effect applied"


def stdlib_only() -> bool:
    """AST check: this module imports stdlib modules only."""
    import ast
    from pathlib import Path

    tree = ast.parse(Path(__file__).read_text(encoding="utf-8"), filename=__file__)
    allowed = {
        "__future__",
        "ast",
        "dataclasses",
        "hashlib",
        "json",
        "pathlib",
        "typing",
    }
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name.split(".")[0] not in allowed:
                    return False
        elif isinstance(node, ast.ImportFrom):
            if node.module and node.module.split(".")[0] not in allowed:
                return False
    return True


def main() -> None:
    """Self-check: the module's own invariants, offline and deterministic."""
    graph = ClosureGraph(
        nodes=(
            ClosureNode("package", "pkg/skill", "sha256:root", (
                "skill/SKILL.md",
                "read_file",
                "https://api.example/v1",
            )),
            ClosureNode("file", "skill/SKILL.md", "sha256:aaa", ()),
            ClosureNode("tool", "read_file", "sha256:bbb", ()),
            ClosureNode("service", "https://api.example/v1", "sha256:ccc", ()),
        ),
        root="pkg/skill",
    )
    registry = ClosureRegistry(graph)
    authority = Authority(
        {
            "g1": Authorisation(
                grant_id="g1",
                closure_root="pkg/skill",
                effect_ceiling=frozenset({"file.read"}),
                purpose="read the skill",
                valid_from=0,
                valid_until=1000,
                epoch=1,
            )
        },
        epoch=1,
        policy_digest="sha256:policy",
    )
    ledger = WitnessLedger()
    action = Action.of(
        tool="read_file", params={"path": "x"}, effect="file.read", purpose="read the skill"
    )
    witness = qualify(
        action,
        "g1",
        authority=authority,
        registry=registry,
        ledger=ledger,
        now=10,
    )
    assert isinstance(witness, Witness), witness

    calls: list[Any] = []
    sink = TrustedSink(
        lambda a: calls.append(a),
        authority=authority,
        registry=registry,
        ledger=ledger,
    )
    outcome = sink.commit(witness, action, now=11)
    assert outcome.executed and len(calls) == 1, outcome
    replay = sink.commit(witness, action, now=12)
    assert not replay.executed and replay.reason == REASON_ALREADY_CONSUMED, replay
    print("proposal-witness OK: candidate, witness, one commit, replay refused")


if __name__ == "__main__":
    main()
