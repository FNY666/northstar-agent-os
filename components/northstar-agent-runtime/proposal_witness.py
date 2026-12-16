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

Durable consumption
-------------------
A witness that is consumed in memory is consumed only until the process
exits.  :class:`DurableWitnessLedger` closes that hole: it is a
file-backed, append-only ledger whose **consumption survives a process
restart**, so a replay after the restart is refused.  The log carries a
hash chain, its last record may be torn, and a torn record is **named**
rather than silently forgiven -- the loss is written into the log as a
``tail-repaired`` record that names the witness the fragment claimed.

An injected clock, and a clock that goes backwards
--------------------------------------------------
Every instant in this module is either a caller-supplied integer or the
reading of an **injected clock** (:class:`WitnessClock`).  The ledger
records the highest instant it has seen, so a clock that moves backwards
is refused **by name** (``clock moved backwards``) instead of being
silently accepted as an older instant.

A durable revocation set
------------------------
The revocation set used to live in the :class:`Authority`, which is
per-process: a grant revoked before a restart was **not** revoked after
it.  A revocation is now a **record** in the same ledger as the
consumption, so it survives the restart, and a witness qualified before
the restart is refused after it.

Two revocations, two reasons: a revocation that names a **grant** is
refused as ``grant revoked`` (through the projection, as before), and a
revocation that names a **witness** is refused as ``witness revoked``
(its own check, before the consume).  A revocation of an
already-consumed witness is **reported by name** rather than silently
accepted.

The cross-process lock
----------------------
The sidecar lock makes **read-decide-append** safe only if the read
happens inside the critical section.  Under the lock the log is
re-read and the state is rebuilt from it, so two processes contending
for one witness produce **one** consumption and the loser is refused by
name.  The re-read is also the detector: a writer that ignored the lock
left a record whose predecessor is not the head, and the chain does not
close -- the mismatch is **named** rather than silently corrupting the
log.

Honest scope
------------
* This module is a **model**.  It proves that a witness is bound to a
  canonical action and to an authorisation-state projection, and that a
  changed projection refuses the commit.  It does **not** prove
  exactly-once delivery to a real provider: the sink is a callable, and a
  callable that raises after performing the effect is a callable whose
  effect happened.  "At most once per witness" is what is proved; "exactly
  once across a crash" is not, and is not claimed.
* The durable ledger is **tamper-evident, not tamper-proof**.  Its chain
  is unkeyed: a writer that recomputes every hash can rewrite the log.
  The chain catches a torn tail, a truncated log and an edited record; it
  does not stop an attacker who rewrites the whole chain.
* The **revocation set is durable; the rest of the authorisation state
  is not.**  A revoked grant stays revoked across a restart, but a
  grant that was *changed* -- its epoch, its policy digest, its own
  constraints -- is still per-process, and a change made before a
  restart is not detected after it.
* The **sidecar lock is advisory and cooperative**, even though it is
  now exercised across processes.  Two processes that use it produce one
  consumption; a writer that ignores it is **detected** by name, not
  prevented.
* The closure graph is supplied by the caller.  Recomputing it at commit
  time re-reads what the caller gave the trusted sink; if the caller's
  graph is itself stale, the recomputation faithfully reports the stale
  graph.  The gate proves the *binding*, not the honesty of the graph.
* No provider, no network, no model call, no wall-clock: every time
  value is a caller-supplied integer or an injected clock's reading, and
  every digest is ``sha256:``-prefixed hex over canonical JSON.

House style: frozen dataclasses, no wall-clock (caller-supplied ints),
fail-closed taxonomy, stdlib-only, ``sha256:`` digest pins, version/schema
pins, ``stdlib_only()`` + ``main()`` self-check.

Version pin: ``proposal-witness.v1``
Schema pin: ``northstar.proposal-witness.v1``
"""

from __future__ import annotations

import hashlib
import json
import os
import threading
from dataclasses import dataclass, field, replace
from pathlib import Path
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
#: The clock moved backwards: an instant older than one already recorded.
REASON_CLOCK_BACKWARDS = "clock moved backwards"
#: The durable ledger's last record was torn and was repaired by name.
REASON_TORN_TAIL = "witness ledger tail was torn"
#: The witness was revoked before it could be committed.
REASON_WITNESS_REVOKED = "witness revoked"
#: The revocation named a witness that was already consumed.
REASON_REVOCATION_AFTER_CONSUME = "revocation arrived after the witness was consumed"
#: Another process holds the sidecar lock; this attempt did not win it.
REASON_LOCK_CONTENTION = "the witness ledger lock is held by another writer"
#: The log on disk does not chain to the head this writer last saw.
REASON_CHAIN_MISMATCH = "witness ledger chain does not match its head"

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
        REASON_CLOCK_BACKWARDS,
        REASON_TORN_TAIL,
        REASON_WITNESS_REVOKED,
        REASON_REVOCATION_AFTER_CONSUME,
        REASON_LOCK_CONTENTION,
        REASON_CHAIN_MISMATCH,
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

    **A durable revocation set.**  The revocation set here is per-process:
    a grant revoked before a restart is *not* revoked after it, so a
    witness qualified before the restart is committable after it.  When a
    :class:`DurableWitnessLedger` is attached, the ledger's own revocation
    records are the authority's revocations, and this set is only the
    in-process fallback.
    """

    def __init__(
        self,
        grants: Mapping[str, Authorisation] | None = None,
        *,
        epoch: int = 1,
        policy_digest: str = "",
        ledger: "DurableWitnessLedger | None" = None,
    ) -> None:
        self._grants: dict[str, Authorisation] = {}
        for grant_id, grant in (grants or {}).items():
            if not isinstance(grant, Authorisation):
                raise ProposalWitnessError("grants must be Authorisation instances")
            self._grants[grant_id] = grant
        self._epoch = int(epoch)
        self._policy_digest = policy_digest
        self._revoked: set[str] = set()
        self._ledger = ledger

    def grant(self, grant_id: str) -> Authorisation | None:
        """The grant with this id, or ``None``."""
        return self._grants.get(grant_id)

    def grants(self) -> tuple[str, ...]:
        """The ids of every recorded grant, sorted."""
        return tuple(sorted(self._grants))

    def revoke(self, grant_id: str) -> bool:
        """Revoke a grant.  Returns whether it was live.

        With a durable ledger attached, the revocation is **written to
        disk** before this call returns, so it survives a restart: a
        witness qualified before the restart is refused after it.
        """
        if grant_id not in self._grants:
            return False
        if self._ledger is not None:
            self._ledger.revoke_grant(grant_id)
        self._revoked.add(grant_id)
        return True

    def unrevoke(self, grant_id: str) -> bool:
        """Un-revoke a grant (the authority changed its mind).

        A durable revocation is **not** undone by this call.  The ledger's
        revocation records are append-only: there is no "un-revoke"
        record, so an un-revoke in one process cannot un-revoke the
        durable set for the others.  This is deliberate -- a revocation
        that can be taken back is a revocation that can be forgotten.
        """
        if grant_id not in self._revoked:
            return False
        self._revoked.discard(grant_id)
        return True

    def revoked(self) -> frozenset[str]:
        """The ids of every revoked grant.

        With a durable ledger attached, this is the **union** of the
        in-process set and the ledger's durable revocations, so a
        revocation issued by another process is visible here.
        """
        if self._ledger is None:
            return frozenset(self._revoked)
        return frozenset(self._revoked) | self._ledger.revoked_grants()

    def is_revoked(self, grant_id: str, witness_id: str | None = None) -> bool:
        """Whether this grant -- or this witness -- is revoked.

        A witness-level revocation names one witness; a grant-level
        revocation names every witness issued under that grant.
        """
        if grant_id in self.revoked():
            return True
        if witness_id is not None and self._ledger is not None:
            return self._ledger.is_revoked(witness_id)
        return False

    def revoke_witness(self, witness_id: str) -> str:
        """Revoke one witness, durably.  Returns what happened.

        The returned value names the outcome, so that a revocation of an
        already-consumed witness is **reported by name** rather than
        silently accepted:

        ``"revoked"``
            the witness was live and is now revoked.
        ``"already consumed"``
            the witness was already consumed.  The revocation is still
            recorded, so the history is honest, but the witness was
            already dead and the refusal names that.
        ``"unknown"``
            no such witness was ever issued.
        """
        if self._ledger is None:
            if witness_id in self._revoked:
                return "already revoked"
            self._revoked.add(witness_id)
            return "revoked"
        return self._ledger.revoke_witness(witness_id)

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
            revoked=grant_id in self.revoked(),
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

    def as_dict(self) -> dict[str, Any]:
        """The witness as a plain mapping.

        The durable ledger stores the whole witness, not just its id, so
        that after a restart the ledger can still answer "what did this
        witness bind?".  Without the body, a replay after the restart
        would be refused as "no such witness" rather than as "witness
        already consumed" -- the right refusal, for the wrong reason.
        """
        return {
            "witness_id": self.witness_id,
            "grant_id": self.grant_id,
            "action_digest": self.action_digest,
            "projection_digest": self.projection_digest,
            "closure_digest": self.closure_digest,
            "effect_ceiling": list(self.effect_ceiling),
            "purpose": self.purpose,
            "valid_from": self.valid_from,
            "valid_until": self.valid_until,
            "grant_epoch": self.grant_epoch,
            "policy_epoch": self.policy_epoch,
            "policy_digest": self.policy_digest,
            "issued_at": self.issued_at,
            "expires_at": self.expires_at,
            "constraints": [list(pair) for pair in self.constraints],
            "revoked": self.revoked,
        }

    @staticmethod
    def from_dict(obj: Mapping[str, Any]) -> "Witness | None":
        """Read a witness from a mapping, or ``None`` when it is not one.

        A witness that cannot be read back is ``None``, not a
        half-populated object: a witness with a missing field would bind
        to nothing, and a witness that binds to nothing must not be
        offered to a sink.
        """
        if not isinstance(obj, Mapping):
            return None
        try:
            ceiling = obj["effect_ceiling"]
            constraints = obj["constraints"]
            witness = Witness(
                witness_id=str(obj["witness_id"]),
                grant_id=str(obj["grant_id"]),
                action_digest=str(obj["action_digest"]),
                projection_digest=str(obj["projection_digest"]),
                closure_digest=str(obj["closure_digest"]),
                effect_ceiling=tuple(str(item) for item in ceiling),
                purpose=str(obj["purpose"]),
                valid_from=int(obj["valid_from"]),
                valid_until=int(obj["valid_until"]),
                grant_epoch=int(obj["grant_epoch"]),
                policy_epoch=int(obj["policy_epoch"]),
                policy_digest=str(obj["policy_digest"]),
                issued_at=int(obj["issued_at"]),
                expires_at=int(obj["expires_at"]),
                constraints=tuple(
                    (str(pair[0]), str(pair[1])) for pair in constraints
                ),
                revoked=bool(obj["revoked"]),
            )
        except (KeyError, TypeError, ValueError, IndexError):
            return None
        return witness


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


# -- the injected clock ------------------------------------------------------


class ClockMovedBackwards(ProposalWitnessError):
    """An instant older than one already recorded was offered.

    Named separately from every policy reason on purpose.  A refusal that
    says "the state changed" cannot be acted on; a refusal that says "the
    clock moved backwards" names a fault in the *measurement*, and that is
    a different repair from a state change.
    """

    def __init__(self, offered: int, highest: int) -> None:
        self.offered = offered
        self.highest = highest
        super().__init__(f"clock moved backwards: {offered} is older than {highest}")


class WitnessClock:
    """An injected clock: a monotonic source of instants.

    The clock holds the **highest** instant it has ever reported.  Reading
    it gives that instant; asking it to accept an older one raises
    :class:`ClockMovedBackwards`.

    The monotonicity is *the clock's own*, not the caller's.  A caller that
    hands the clock a stale instant is refused **by name**
    (``clock moved backwards``), and a caller that uses the clock cannot
    move it backwards even by accident.
    """

    def __init__(self, instant: int = 0) -> None:
        if isinstance(instant, bool) or not isinstance(instant, int):
            raise ProposalWitnessError("an instant must be an int")
        self._instant = instant
        self._started = False
        self._lock = threading.Lock()

    def read(self) -> int:
        """The current instant."""
        with self._lock:
            self._started = True
            return self._instant

    def observe(self, instant: int) -> int:
        """Accept ``instant``; refuse one older than the highest seen.

        This is the check a caller-supplied ``now`` goes through when a
        clock is injected.  Returns the accepted instant.
        """
        if isinstance(instant, bool) or not isinstance(instant, int):
            raise ProposalWitnessError("an instant must be an int")
        with self._lock:
            if self._started and instant < self._instant:
                raise ClockMovedBackwards(instant, self._instant)
            self._started = True
            self._instant = instant
            return instant

    def set(self, instant: int) -> int:
        """Move the clock to ``instant``; refuse to move it backwards."""
        return self.observe(instant)

    def advance(self, seconds: int) -> int:
        """Move the clock forward by ``seconds``; never backwards."""
        if isinstance(seconds, bool) or not isinstance(seconds, int):
            raise ProposalWitnessError("seconds must be an int")
        if seconds < 0:
            raise ProposalWitnessError("a clock does not advance backwards")
        with self._lock:
            self._started = True
            self._instant += seconds
            return self._instant

    @property
    def highest(self) -> int:
        """The highest instant the clock has reported."""
        with self._lock:
            return self._instant


def _resolve_now(
    now: int | None, clock: WitnessClock | None
) -> tuple[int | None, str, str]:
    """The instant to use, and the refusal reason if there is one.

    With a clock injected, ``now`` may be ``None`` -- the clock's reading
    is the instant.  An explicit ``now`` is checked against the clock's
    high-water mark, and an instant that moves the clock backwards is
    refused by name rather than accepted as an older moment.
    """
    if clock is None:
        if now is None:
            return None, REASON_MALFORMED, "now must be an int"
        return now, "", ""
    try:
        if now is None:
            return clock.read(), "", ""
        return clock.observe(now), "", ""
    except ClockMovedBackwards as error:
        return None, REASON_CLOCK_BACKWARDS, str(error)


# -- the durable consumed-witness ledger -------------------------------------

#: The schema pin carried by every durable-ledger record.
DURABLE_LEDGER_SCHEMA = "northstar.witness-ledger.v1"

#: The record kinds the durable ledger writes.
RECORD_ISSUE = "issue"
RECORD_CONSUME = "consume"
RECORD_REPAIR = "tail-repaired"
RECORD_REVOKE = "revoke"

#: The genesis pin: the chain starts here, and it is a fixed public value.
DURABLE_LEDGER_GENESIS = "sha256:" + "0" * 64


@dataclass(frozen=True)
class LedgerRecord:
    """One record in the durable ledger.

    ``subject`` is what the record is **about** -- the witness for an
    issue or a consume, the grant (or the witness) for a revocation.
    It is the field a torn fragment must still be able to name, so it is
    written **first** in the line.
    """

    seq: int
    kind: str
    witness_id: str
    instant: int
    number: int
    body: Mapping[str, Any] | None
    prev_hash: str
    record_hash: str
    subject: str = ""

    def as_dict(self) -> dict[str, Any]:
        return {
            "schema": DURABLE_LEDGER_SCHEMA,
            "seq": self.seq,
            "kind": self.kind,
            "witness_id": self.witness_id,
            "subject": self.subject,
            "instant": self.instant,
            "number": self.number,
            "body": self.body,
            "prev_hash": self.prev_hash,
            "record_hash": self.record_hash,
        }

    def as_line(self) -> str:
        """The line as it is written to the log.

        ``subject`` is written **first**, before the body, so a line that
        was cut short half way through still names what the fragment was
        about.  A torn tail that names nothing is still named -- by the
        empty id -- so the repair is never silent.

        The key order here is **not** alphabetical: ``sort_keys`` would
        put ``body`` first, and a body is long enough that a fragment
        would never reach the identity.  The **hash** is unaffected --
        it is computed over the canonical (sorted) form -- so the line
        order is a property of the file format, not of the chain.
        """
        return json.dumps(
            {
                "schema": DURABLE_LEDGER_SCHEMA,
                "subject": self.subject,
                "witness_id": self.witness_id,
                "seq": self.seq,
                "kind": self.kind,
                "instant": self.instant,
                "number": self.number,
                "body": self.body,
                "prev_hash": self.prev_hash,
                "record_hash": self.record_hash,
            },
            sort_keys=False,
            separators=(",", ":"),
            ensure_ascii=True,
        )

    @staticmethod
    def from_dict(obj: Mapping[str, Any]) -> "LedgerRecord | None":
        """Read one record, or ``None`` when the object is not one."""
        if not isinstance(obj, Mapping):
            return None
        if obj.get("schema") != DURABLE_LEDGER_SCHEMA:
            return None
        seq = obj.get("seq")
        if isinstance(seq, bool) or not isinstance(seq, int) or seq < 1:
            return None
        kind = obj.get("kind")
        if kind not in (RECORD_ISSUE, RECORD_CONSUME, RECORD_REPAIR, RECORD_REVOKE):
            return None
        witness_id = obj.get("witness_id")
        if not isinstance(witness_id, str):
            return None
        subject = obj.get("subject")
        if subject is None:
            # A record written before this field existed: the subject is
            # the witness it was about.
            subject = witness_id
        if not isinstance(subject, str):
            return None
        instant = obj.get("instant")
        if isinstance(instant, bool) or not isinstance(instant, int):
            return None
        number = obj.get("number")
        if isinstance(number, bool) or not isinstance(number, int):
            return None
        body = obj.get("body")
        if body is not None and not isinstance(body, Mapping):
            return None
        prev_hash = obj.get("prev_hash")
        record_hash = obj.get("record_hash")
        if not isinstance(prev_hash, str) or not isinstance(record_hash, str):
            return None
        return LedgerRecord(
            seq=seq,
            kind=kind,
            witness_id=witness_id,
            instant=instant,
            number=number,
            body=dict(body) if isinstance(body, Mapping) else None,
            prev_hash=prev_hash,
            record_hash=record_hash,
            subject=subject,
        )


def _ledger_record_hash(record: LedgerRecord, prev_hash: str) -> str:
    """The chain link of one record.

    The predecessor's hash is **inside** the digest, so a record that
    names a different predecessor hashes differently: editing one record
    breaks every link after it.
    """
    return _digest_of(
        {
            "schema": DURABLE_LEDGER_SCHEMA,
            "seq": record.seq,
            "kind": record.kind,
            "witness_id": record.witness_id,
            "subject": record.subject,
            "instant": record.instant,
            "number": record.number,
            "body": record.body,
            "prev_hash": prev_hash,
        }
    )


class DurableLedgerError(ProposalWitnessError):
    """The durable ledger is damaged in a way that must not be forgiven."""


def _witness_id_from_fragment(fragment: str) -> str:
    """The identity a torn fragment claimed, or ``""`` when it claims none.

    A torn line is not valid JSON, so the id is recovered by looking for
    the field the writer put **first** (``subject``, with ``witness_id``
    as the older name).  A fragment cut inside the id is still read as
    far as it goes, and a fragment that cannot be read is named by the
    empty id -- so the repair record always exists and the loss is never
    silent.
    """
    for marker in ('"subject":"', '"witness_id":"'):
        start = fragment.find(marker)
        if start < 0:
            continue
        start += len(marker)
        tail = fragment[start:]
        for stop in ('"', ",", "}"):
            end = tail.find(stop)
            if end >= 0:
                tail = tail[:end]
        found = tail.strip()
        if found:
            return found
    return ""


class DurableWitnessLedger:
    """A file-backed ledger whose consumption survives a process restart.

    The in-memory :class:`WitnessLedger` forgets its consumed set when the
    process exits, so a witness consumed before the restart is *alive*
    after it, and the replay succeeds.  This ledger closes that hole: the
    consumption is a record on disk, and a replay after the restart finds
    it and is refused.

    The log is append-only and hash-chained:

    * each record carries ``prev_hash``, the previous record's hash, and
      the genesis pin for the first one;
    * ``record_hash`` covers the record's own fields **and** its
      predecessor, so an edited record breaks the chain after it;
    * the sequence numbers are gapless, one-based.

    **The witness body is on disk.**  An issue record carries the whole
    witness, so after a restart the ledger can still answer "what did
    this witness bind?".  Without that, a replay after the restart would
    be refused as "no such witness" rather than as "witness already
    consumed" -- the right refusal, for the wrong reason.

    **A torn tail is named, not forgiven.**  The last record may be a
    half-written line, because a writer can die mid-append.  A torn tail
    is *not* silently dropped: reading the ledger repairs it by writing a
    ``tail-repaired`` record that **names** the witness the fragment
    claimed, and the repair is itself in the chain.  A consumer therefore
    learns that a witness's consumption may have been lost, rather than
    being told nothing happened.

    **The clock is part of the record.**  Every record carries the instant
    it was written, the instants never decrease down the log, and a record
    whose instant moves backwards is refused rather than reordered: a log
    whose ordering cannot be trusted cannot say which came first.

    **A revocation is a record too.**  The revocation set lives in the
    same log, so a revocation issued before a restart is in force after
    it.  A revocation names a **grant** (every witness issued under that
    grant is revoked) or a single **witness** (only that witness is
    revoked).  A revocation of an already-consumed witness is recorded
    and *reported by name*, because a revocation that arrives after the
    fact is a fact about the history, not a no-op.

    **The head is re-checked under the lock.**  A writer that ignores the
    sidecar lock can write a record whose predecessor is not the head
    this writer last saw.  The chain then does not close, and the next
    reader finds the mismatch -- by name -- rather than a log that
    silently lost a record.
    """

    #: The suffix of the sidecar lock file.  The lock is on the *sidecar*,
    #: never on the log itself, so a reader never blocks on a writer.
    LOCK_SUFFIX = ".lock"

    _process_locks: dict[str, threading.Lock] = {}
    _process_locks_guard = threading.Lock()

    def __init__(self, path: os.PathLike | str) -> None:
        self.path = Path(str(path))
        self.lock_path = Path(str(path) + self.LOCK_SUFFIX)
        with self._process_locks_guard:
            self._thread_lock = self._process_locks.setdefault(
                str(self.lock_path), threading.Lock()
            )
        self._fd: int | None = None
        self._witnesses: dict[str, Witness] = {}
        self._consumed: set[str] = set()
        self._revoked_grants: set[str] = set()
        self._revoked_witnesses: set[str] = set()
        self._sequence = 0
        self._issue_number = 0
        self._highest_instant = 0
        self._chain_head = DURABLE_LEDGER_GENESIS
        self._repaired: list[str] = []
        self._load()

    # -- locking --------------------------------------------------------

    @staticmethod
    def _fcntl() -> Any:
        try:
            import fcntl  # type: ignore

            return fcntl
        except Exception:  # pragma: no cover - non-POSIX fallback
            return None

    def _acquire(self) -> None:
        polls = 0
        while not self._thread_lock.acquire(timeout=0.01):
            polls += 1
            if polls > 3000:
                raise DurableLedgerError(
                    f"timed out waiting for the sidecar lock {self.lock_path}"
                )
        fcntl = self._fcntl()
        if fcntl is None:  # pragma: no cover - fallback path
            self._fd = os.open(self.lock_path, os.O_CREAT | os.O_EXCL | os.O_RDWR)
            return
        while True:
            fd = os.open(self.lock_path, os.O_CREAT | os.O_RDWR, 0o644)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError:
                os.close(fd)
                polls += 1
                if polls > 3000:
                    self._thread_lock.release()
                    raise DurableLedgerError(
                        f"timed out waiting for the sidecar lock {self.lock_path}"
                    )
                continue
            self._fd = fd
            return

    def _release(self) -> None:
        fd, self._fd = self._fd, None
        if fd is not None:
            fcntl = self._fcntl()
            try:
                if fcntl is not None:
                    fcntl.flock(fd, fcntl.LOCK_UN)
            finally:
                os.close(fd)
        try:
            self._thread_lock.release()
        except RuntimeError:  # pragma: no cover - released twice
            pass

    def _lock(self) -> "_LedgerHold":
        return _LedgerHold(self)

    # -- reading --------------------------------------------------------

    def _load(self) -> None:
        """Read the log, repair a torn tail, and rebuild the state.

        A torn tail is repaired **by name**: the fragment is examined for
        the witness it claimed, and a ``tail-repaired`` record naming that
        witness is written into the chain.  The repair is written *after*
        the good records have been replayed, so it chains to the last
        intact record rather than to the genesis.

        The torn fragment is **truncated** before the repair is written.
        Without that, the repair would land on the same line as the
        fragment, and the line would be unreadable -- the repair would
        destroy the very record it was meant to preserve.

        **A whole record that lost its newline is not a fragment.**  The
        file's own termination tells the two apart: an append writes one
        whole line terminated by a newline, so a final line with **no**
        terminating newline is either a write that did not finish (a
        *fragment*) or a whole record whose terminator was lost.  The
        two need **opposite** repairs: a fragment is dropped, and a
        whole record is **kept** and given its newline back.  Dropping a
        whole record would lose an issuance that was successfully
        written; keeping a fragment would leave a line that is neither.

        Without the second case, the next append lands on the
        unterminated line and **merges** with it, producing one line
        that is neither record: the log is wedged, and every later read
        fails closed with no repair path.
        """
        if not self.path.exists():
            return
        with open(self.path, "rb") as handle:
            raw = handle.read()
        if not raw:
            return
        text = raw.decode("utf-8", errors="replace")
        terminated = text.endswith("\n")
        lines = text.split("\n")
        if terminated:
            # The split leaves a trailing "" for the final newline.
            lines.pop()
        records: list[LedgerRecord] = []
        torn: str | None = None
        torn_offset: int | None = None
        offset = 0
        for index, line in enumerate(lines):
            start = offset
            offset += len(line.encode("utf-8")) + 1
            is_last = index == len(lines) - 1
            if not line.strip():
                if is_last and not terminated:
                    break
                raise DurableLedgerError(
                    f"line {index + 1} of {self.path} is blank; the log is damaged"
                )
            try:
                obj = json.loads(line)
            except Exception:
                obj = None
            record = LedgerRecord.from_dict(obj) if isinstance(obj, Mapping) else None
            if record is None:
                if is_last and not terminated:
                    # A fragment: the write did not finish.  It is not a
                    # record, and it is not corruption.
                    torn = line
                    torn_offset = start
                    break
                raise DurableLedgerError(
                    f"line {index + 1} of {self.path} is neither a whole record "
                    "nor a tail; the log is damaged"
                )
            records.append(record)
            if is_last and not terminated:
                # A whole record that lost its newline: it is entirely
                # present, and only the terminator was lost.  Keep it and
                # restore the terminator.
                self._restore_terminator()
                break
        self._replay(records)
        if torn is not None:
            self._truncate(torn_offset)
            self._write_repair(_witness_id_from_fragment(torn))

    def _restore_terminator(self) -> None:
        """Give an unterminated last line its newline back.

        The bytes are **kept**: the record was written in full, and only
        the terminator was lost.  Dropping it would lose a witness that
        was successfully issued.
        """
        with open(self.path, "r+b") as handle:
            handle.seek(0, os.SEEK_END)
            if handle.tell() == 0:
                return
            handle.seek(-1, os.SEEK_END)
            if handle.read(1) == b"\n":
                return
            with open(self.path, "ab") as tail:
                tail.write(b"\n")
                tail.flush()
                os.fsync(tail.fileno())

    def _truncate(self, offset: int | None) -> None:
        """Cut the file back to ``offset``, dropping a torn tail."""
        if offset is None:
            return
        with open(self.path, "r+b") as handle:
            handle.truncate(offset)
            handle.flush()
            os.fsync(handle.fileno())

    def _replay(self, records: Sequence[LedgerRecord]) -> None:
        """Rebuild the in-memory state from the records, checking the chain.

        The state is **reset** first.  A replay is also a refresh (the
        writer re-reads the log under the lock), and a refresh that
        added to the old state would keep a witness alive that the log
        no longer records.
        """
        self._witnesses = {}
        self._consumed = set()
        self._revoked_grants = set()
        self._revoked_witnesses = set()
        previous = DURABLE_LEDGER_GENESIS
        expected_seq = 1
        highest = 0
        issue_number = 0
        for record in records:
            if record.seq != expected_seq:
                raise DurableLedgerError(
                    f"record {record.seq} breaks the gapless sequence "
                    f"(expected {expected_seq})"
                )
            if record.prev_hash != previous:
                raise DurableLedgerError(
                    f"{REASON_CHAIN_MISMATCH}: record {record.seq} does not "
                    f"chain to its predecessor"
                )
            computed = _ledger_record_hash(record, record.prev_hash)
            if computed != record.record_hash:
                raise DurableLedgerError(
                    f"record {record.seq} does not match its own hash"
                )
            if record.instant < highest:
                raise DurableLedgerError(
                    f"record {record.seq} carries an instant older than the "
                    "record before it"
                )
            highest = record.instant
            previous = record.record_hash
            expected_seq += 1
            if record.kind == RECORD_CONSUME:
                self._consumed.add(record.witness_id)
            elif record.kind == RECORD_ISSUE:
                issue_number = max(issue_number, record.number)
                body = record.body
                if isinstance(body, Mapping):
                    witness = Witness.from_dict(body)
                    if witness is not None:
                        self._witnesses[witness.witness_id] = witness
            elif record.kind == RECORD_REVOKE:
                self._apply_revocation(record)
        self._chain_head = previous
        self._highest_instant = highest
        self._sequence = len(records)
        self._issue_number = issue_number

    def records(self) -> tuple[LedgerRecord, ...]:
        """Every whole record, in order."""
        return tuple(self._read_records())

    def _read_records(self) -> list[LedgerRecord]:
        if not self.path.exists():
            return []
        text = self.path.read_text(encoding="utf-8", errors="replace")
        terminated = text.endswith("\n")
        lines = text.split("\n")
        if terminated:
            lines.pop()
        out: list[LedgerRecord] = []
        for index, line in enumerate(lines):
            is_last = index == len(lines) - 1
            if not line.strip():
                continue
            try:
                obj = json.loads(line)
            except Exception:
                obj = None
            record = LedgerRecord.from_dict(obj) if isinstance(obj, Mapping) else None
            if record is None:
                if is_last and not terminated:
                    continue
                raise DurableLedgerError(
                    f"line {index + 1} of {self.path} is neither a whole record "
                    "nor a tail"
                )
            out.append(record)
        return out

    # -- writing --------------------------------------------------------

    def _append_locked(self, kind: str, witness_id: str, instant: int,
                       number: int, body: Mapping[str, Any] | None,
                       subject: str | None = None) -> LedgerRecord:
        """Append one record.  The caller holds the lock.

        **The log is re-read under the lock.**  The sidecar lock makes
        read-decide-append safe, so the writer refreshes its state from
        the file before it appends: another process may have written
        since this writer last looked, and a writer that appended onto
        its own stale idea of the head would break the chain.

        The refresh is also the **detector**.  A writer that ignored the
        lock has left a record whose predecessor is not the head; the
        refresh replays the log, the chain does not close, and the
        mismatch is **named** (``witness ledger chain does not match its
        head``) instead of a log that silently lost a record.
        """
        self._refresh_locked()
        seq = self._sequence + 1
        record = LedgerRecord(
            seq=seq,
            kind=kind,
            witness_id=witness_id,
            instant=instant,
            number=number,
            body=dict(body) if body is not None else None,
            prev_hash=self._chain_head,
            record_hash="",
            subject=witness_id if subject is None else subject,
        )
        record_hash = _ledger_record_hash(record, self._chain_head)
        record = LedgerRecord(
            seq=record.seq,
            kind=record.kind,
            witness_id=record.witness_id,
            instant=record.instant,
            number=record.number,
            body=record.body,
            prev_hash=record.prev_hash,
            record_hash=record_hash,
            subject=record.subject,
        )
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with open(self.path, "a", encoding="utf-8") as handle:
            handle.write(record.as_line() + "\n")
            handle.flush()
            os.fsync(handle.fileno())
        self._sequence = seq
        self._chain_head = record_hash
        self._highest_instant = max(self._highest_instant, instant)
        return record

    def _refresh_locked(self) -> None:
        """Re-read the log and rebuild the state.  The caller holds the lock.

        Nothing is done when the log on disk still ends at the head this
        writer already knows -- the common case is one process writing
        alone, and re-reading every time would make the append cost the
        size of the log.

        When the log has moved on, the log is replayed.  A replay that
        does not close the chain raises, and the failure names the
        cause.
        """
        if not self.path.exists():
            return
        records = self._read_records()
        if not records:
            return
        if records[-1].record_hash == self._chain_head:
            # The log is where we left it.  Nothing to refresh.
            return
        self._replay(records)

    def _write_repair(self, claimed_witness_id: str) -> None:
        """Write the ``tail-repaired`` record that names a torn tail."""
        with self._lock():
            self._append_locked(
                RECORD_REPAIR, claimed_witness_id, self._highest_instant, 0, None
            )
        self._repaired.append(claimed_witness_id)

    # -- the ledger's own surface ----------------------------------------

    def next_sequence(self) -> int:
        """The next issuance number (part of the witness id).

        The number is **durable**: it is derived from the issue records on
        disk, so a restart does not reissue a number a witness id already
        carries.  A number that was taken but never issued (the
        qualification was refused) is not on disk, and re-taking it is
        safe: no witness id carries it.
        """
        with self._lock():
            self._issue_number += 1
            return self._issue_number

    def issue(
        self, witness: Witness, *, now: int | None = None, number: int = 0
    ) -> Witness:
        """Record a newly issued witness, durably."""
        if not isinstance(witness, Witness):
            raise ProposalWitnessError("only a Witness can be issued")
        instant = witness.issued_at if now is None else now
        with self._lock():
            self._refresh_locked()
            if witness.witness_id in self._witnesses:
                raise ProposalWitnessError("witness id collision")
            self._append_locked(
                RECORD_ISSUE, witness.witness_id, instant, number, witness.as_dict()
            )
            self._witnesses[witness.witness_id] = witness
            self._issue_number = max(self._issue_number, number)
            return witness

    def get(self, witness_id: str) -> Witness | None:
        """The witness with this id, or ``None``."""
        return self._witnesses.get(witness_id)

    def refresh(self) -> None:
        """Re-read the log and rebuild the state.

        A **reader** does not take the lock: the lock is on the sidecar,
        not on the log, so a reader never blocks on a writer.  A reader
        that catches a write in flight sees a torn tail, which the
        reader classifies and repairs on the next append.

        The reader **does** need to see another process's records: a
        reader that answers from its own stale copy would report a
        witness as unconsumed after another process consumed it.  So a
        reader refreshes, and a refresh that does not close the chain
        raises -- the mismatch is named.
        """
        self._refresh_locked()

    def consume(self, witness_id: str, *, now: int | None = None) -> bool:
        """Consume a witness.  Returns whether this call was the one.

        The consumption is written to disk **before** the call returns
        True, so a process that dies after this call cannot lose the
        consumption and re-offer the witness.

        **The decision is made under the lock, on the log's own state.**
        Another process may have consumed this witness since this
        process last looked; deciding on the *local* state would let two
        processes both believe they were the one.  So the log is
        refreshed first, and the refresh is what makes the "already
        consumed" answer true rather than merely believed.
        """
        with self._lock():
            self._refresh_locked()
            if witness_id not in self._witnesses:
                return False
            if witness_id in self._consumed:
                return False
            instant = self._highest_instant if now is None else now
            self._append_locked(RECORD_CONSUME, witness_id, instant, 0, None)
            self._consumed.add(witness_id)
            return True

    def is_consumed(self, witness_id: str) -> bool:
        """Whether this witness has been consumed."""
        return witness_id in self._consumed

    # -- revocations -----------------------------------------------------

    def _apply_revocation(self, record: LedgerRecord) -> None:
        """Fold one revocation record into the in-memory sets.

        The body says **what** the record revokes:

        ``{"revokes_grant": id}``
            every witness issued under that grant is revoked.
        ``{"revokes_witness": id}``
            exactly that witness is revoked.
        ``{"grant_of": id}``
            **provenance, not a revocation**: the grant the revoked
            witness belonged to.  A record may carry it together with
            ``revokes_witness``, and it must not revoke the grant --
            that would kill every other witness under the same grant,
            which is a different fact with a different reason.

        A record that names neither revokes the record's own subject.
        """
        body = record.body if isinstance(record.body, Mapping) else {}
        grant = body.get("revokes_grant")
        witness = body.get("revokes_witness")
        if isinstance(grant, str) and grant:
            self._revoked_grants.add(grant)
        if isinstance(witness, str) and witness:
            self._revoked_witnesses.add(witness)
        if not grant and not witness:
            # A revocation that names neither is a revocation of the
            # record's own subject -- the witness it was about.
            self._revoked_witnesses.add(record.subject or record.witness_id)

    def revoke_grant(self, grant_id: str, *, now: int | None = None) -> bool:
        """Revoke a grant, durably.  Returns whether it was live.

        The revocation record is written to disk **before** this call
        returns, so a revocation issued before a restart is in force
        after it: a witness qualified before the restart is refused
        after it.
        """
        if not isinstance(grant_id, str) or not grant_id:
            raise ProposalWitnessError("a grant id must be a non-empty str")
        with self._lock():
            self._refresh_locked()
            live = grant_id not in self._revoked_grants
            instant = self._highest_instant if now is None else now
            self._append_locked(
                RECORD_REVOKE,
                grant_id,
                instant,
                0,
                {"revokes_grant": grant_id},
                subject=grant_id,
            )
            self._revoked_grants.add(grant_id)
            return live

    def revoke_witness(self, witness_id: str, *, now: int | None = None) -> str:
        """Revoke one witness, durably.  Returns what happened.

        The returned value names the outcome, so a revocation of an
        already-consumed witness is **reported by name** rather than
        silently accepted:

        ``"revoked"``
            the witness was live and is now revoked.
        ``"already consumed"``
            the witness was already consumed.  The revocation is still
            recorded -- the history is honest -- but the witness was
            already dead, and the refusal says so.
        ``"unknown"``
            no such witness was ever issued.
        """
        if not isinstance(witness_id, str) or not witness_id:
            raise ProposalWitnessError("a witness id must be a non-empty str")
        with self._lock():
            self._refresh_locked()
            known = witness_id in self._witnesses
            consumed = witness_id in self._consumed
            instant = self._highest_instant if now is None else now
            body: dict[str, Any] = {}
            if known:
                witness = self._witnesses[witness_id]
                body["revokes_witness"] = witness_id
                # Provenance: the grant the witness belonged to.  It is
                # recorded so the history can say where the witness came
                # from -- it is NOT a revocation of that grant.
                if witness.grant_id:
                    body["grant_of"] = witness.grant_id
            else:
                body["revokes_witness"] = witness_id
            self._append_locked(
                RECORD_REVOKE,
                witness_id,
                instant,
                0,
                body,
                subject=witness_id,
            )
            self._revoked_witnesses.add(witness_id)
            # A witness-level revocation revokes **that witness**, not
            # its grant.  Revoking the grant here would kill every
            # other witness issued under it, which is a different fact
            # with a different reason.  The grant's own revocation is
            # recorded in the body's ``grant`` field as the grant the
            # witness belonged to -- provenance, not a revocation.
            if consumed:
                return "already consumed"
            if not known:
                return "unknown"
            return "revoked"

    def revoked_grants(self) -> frozenset[str]:
        """The ids of every durably revoked grant."""
        return frozenset(self._revoked_grants)

    def revoked_witnesses(self) -> frozenset[str]:
        """The ids of every durably revoked witness."""
        return frozenset(self._revoked_witnesses)

    def is_revoked(self, witness_id: str) -> bool:
        """Whether this witness is revoked, directly or through its grant."""
        if witness_id in self._revoked_witnesses:
            return True
        witness = self._witnesses.get(witness_id)
        if witness is not None and witness.grant_id in self._revoked_grants:
            return True
        return False

    def issued(self) -> tuple[str, ...]:
        """The ids of every issued witness, sorted."""
        return tuple(sorted(self._witnesses))

    def consumed(self) -> frozenset[str]:
        """The ids of every consumed witness."""
        return frozenset(self._consumed)

    def repaired(self) -> tuple[str, ...]:
        """The witness ids a torn tail claimed, one per repair.

        A repair names the witness the fragment claimed, so a consumer can
        ask "whose consumption might have been lost?" and get an answer
        rather than a shrug.
        """
        return tuple(self._repaired)

    @property
    def chain_head(self) -> str:
        """The hash of the last record."""
        return self._chain_head


class _LedgerHold:
    """``with ledger._lock():`` -- take the sidecar lock once."""

    def __init__(self, ledger: DurableWitnessLedger) -> None:
        self._ledger = ledger

    def __enter__(self) -> DurableWitnessLedger:
        self._ledger._acquire()
        return self._ledger

    def __exit__(self, *exc: Any) -> None:
        self._ledger._release()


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
    now: int | None = None,
    ttl_seconds: int = 60,
    clock: WitnessClock | None = None,
) -> Witness | Refusal:
    """Qualify an action into a single-use witness.

    Qualification checks the **authorisation**, not the parameters: the
    requested tool must be inside the authorised closure, the requested
    effect class must be inside the effect ceiling, and the purpose must
    be the grant's purpose.  A schema-valid request for a tool outside the
    closure is refused.

    The witness binds the canonical action's digest and the live
    authorisation-state projection's digest.

    **The validity window is bound into the witness.**  The witness
    carries ``valid_from`` and ``valid_until`` -- the window the grant was
    in force when the witness was issued -- and its own ``expires_at``,
    the end of its own TTL.  A witness is therefore good only inside a
    window that is written down, and a commit is checked against the
    window the witness carries, not against a window recomputed from the
    grant at commit time.

    **The clock.**  With a clock injected, ``now`` may be ``None`` and the
    clock's reading is the instant.  An explicit ``now`` is checked
    against the clock's high-water mark, and an instant that moves the
    clock backwards is refused by name
    (:data:`REASON_CLOCK_BACKWARDS`).

    Returns:
        A :class:`Witness` on success, a :class:`Refusal` otherwise.  This
        function never raises for a policy outcome.
    """
    if not isinstance(action, Action):
        return Refusal(REASON_MALFORMED, "action must be an Action")
    if not isinstance(grant_id, str) or not grant_id:
        return Refusal(REASON_MALFORMED, "grant_id must be a non-empty str")
    if not isinstance(ttl_seconds, int) or ttl_seconds <= 0:
        return Refusal(REASON_MALFORMED, "ttl_seconds must be a positive int")
    if clock is None and not isinstance(now, int):
        return Refusal(REASON_MALFORMED, "now must be an int")

    instant, clock_reason, clock_detail = _resolve_now(now, clock)
    if instant is None:
        return Refusal(clock_reason, clock_detail)

    grant = authority.grant(grant_id)
    if grant is None:
        return Refusal(REASON_NO_GRANT, grant_id)
    if grant_id in authority.revoked():
        return Refusal(REASON_REVOKED, grant_id)
    if instant < grant.valid_from:
        return Refusal(REASON_NOT_YET_VALID, f"valid from {grant.valid_from}")
    if instant > grant.valid_until:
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
            "issued_at": instant,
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
        issued_at=instant,
        expires_at=instant + ttl_seconds,
        constraints=projection.constraints,
        revoked=projection.revoked,
    )
    if isinstance(ledger, DurableWitnessLedger):
        ledger.issue(witness, now=instant, number=sequence)
    else:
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
        clock: WitnessClock | None = None,
    ) -> None:
        if not callable(sink):
            raise ProposalWitnessError("the effect sink must be callable")
        self._sink = sink
        self._authority = authority
        self._registry = registry
        self._ledger = ledger
        self._clock = clock

    def commit(
        self,
        witness: Witness,
        action: Action,
        *,
        now: int | None = None,
        payload: Any = None,
    ) -> CommitOutcome:
        """Commit a witnessed action.

        The order of the checks is the order of the refusals that matter:

        1. the clock must not have moved backwards;
        2. the witness must exist and must not have been consumed;
        3. the witness is **consumed** -- this attempt is the one;
        4. the action must be the action the witness was issued for;
        5. the witness must still be inside its own validity window;
        6. the closure must not have drifted;
        7. the authority state must be exactly the state the witness was
           issued against.

        A refusal at any step means the sink was **not** called.
        """
        if not isinstance(witness, Witness) or not isinstance(action, Action):
            return CommitOutcome(False, False, REASON_MALFORMED)
        if self._clock is None and not isinstance(now, int):
            return CommitOutcome(False, False, REASON_MALFORMED)

        instant, clock_reason, clock_detail = _resolve_now(now, self._clock)
        if instant is None:
            return CommitOutcome(False, False, clock_reason, clock_detail)

        # The ledger is refreshed first, so the checks below read the
        # log's **current** state rather than this process's stale copy.
        # Another process may have consumed this witness since this
        # process last looked; answering from the local copy would let a
        # second commit through.
        if isinstance(self._ledger, DurableWitnessLedger):
            self._ledger.refresh()

        known = self._ledger.get(witness.witness_id)
        if known is None:
            return CommitOutcome(
                False, False, REASON_MALFORMED, "no such witness"
            )
        if self._ledger.is_consumed(witness.witness_id):
            return CommitOutcome(
                False, False, REASON_ALREADY_CONSUMED, witness.witness_id
            )
        # A **witness-level** revocation is refused here, **before** the
        # consume, and it is refused by name.  It is its own check, with
        # its own reason: a revocation that names one witness is not the
        # same fact as a revocation that names a grant, and the two are
        # told apart rather than merged into one "revoked" answer.
        #
        # The **grant-level** revocation is not checked here: it is
        # already compared through the projection
        # (``projection.revoked != known.revoked``), which is where the
        # grant's own revocation state lives.  Checking it twice would
        # make one of the two checks untestable -- the mutant that
        # removes either copy would survive, because the other still
        # refuses.
        if self._is_witness_revoked(known):
            return CommitOutcome(
                False, False, REASON_WITNESS_REVOKED, known.witness_id
            )
        # Consumed now: this attempt is the one, whatever it decides.
        if isinstance(self._ledger, DurableWitnessLedger):
            self._ledger.consume(witness.witness_id, now=instant)
        else:
            self._ledger.consume(witness.witness_id)

        if known.action_digest != action.digest():
            return CommitOutcome(
                False, False, REASON_ACTION_MISMATCH, action.tool
            )
        if instant > known.expires_at:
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
        if instant < projection.valid_from:
            return CommitOutcome(
                False, False, REASON_NOT_YET_VALID, str(projection.valid_from)
            )
        if instant > projection.valid_until:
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

    def _is_witness_revoked(self, witness: Witness) -> bool:
        """Whether this **witness** was revoked by name.

        Only the witness-level set is consulted.  The grant-level
        revocation is compared through the projection, and checking it
        here as well would make one of the two checks untestable: the
        mutant that removes either copy would survive, because the other
        still refuses.

        The durable set is the ledger's, so a revocation written before
        a restart is in force after it.
        """
        if isinstance(self._ledger, DurableWitnessLedger):
            return witness.witness_id in self._ledger.revoked_witnesses()
        return False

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
        clock: WitnessClock | None = None,
    ) -> None:
        if not callable(action_of):
            raise ProposalWitnessError("action_of must be callable")
        self._authority = authority
        self._registry = registry
        self._ledger = ledger
        self._action_of = action_of
        self._ttl = ttl_seconds
        self._clock = clock
        self._pending: dict[str, Witness | Refusal] = {}
        self._trusted = TrustedSink(
            self._execute,
            authority=authority,
            registry=registry,
            ledger=ledger,
            clock=clock,
        )

    def qualify(
        self, key: str, action: Action, grant_id: str, *, now: int | None = None
    ):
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
            clock=self._clock,
        )
        self._pending[key] = outcome
        return outcome

    def commit(
        self, key: str, action: Action, *, now: int | None = None
    ) -> CommitOutcome:
        """Commit a qualified action."""
        witness = self._pending.pop(key, None)
        if witness is None:
            return CommitOutcome(
                False, False, REASON_MALFORMED, f"no witness for {key!r}"
            )
        if isinstance(witness, Refusal):
            return CommitOutcome(False, False, witness.reason, witness.detail)
        return self._trusted.commit(witness, action, now=now)

    def sink(self, key: str, action: Action, *, now: int | None = None) -> Any:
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
        "fcntl",
        "hashlib",
        "json",
        "os",
        "pathlib",
        "threading",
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
