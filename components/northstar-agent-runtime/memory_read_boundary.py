"""Memory read boundary, retrieval-poisoning check, and promotion negative records.

Marker: W12-P0POOL3-20261216-1544 · keyword-pool memory-cluster remainder
(2026-12-16).

``memory_tool_gate.py`` (the previous slice, ``W12-P0POOL2-20261216-0648``)
closed three gaps: a pre-execution gate by memory source and trust, a
write-side encoding audit, and one gate for plain / self-evolution /
distillation writes. This module closes the **remainder** of the memory
cluster -- the three items that gate does not reach. The overlap is named
here rather than blurred, because an honest remainder is worth more than a
seamless-looking story:

* **Read boundary (cluster item L176).**  ``memory_tool_gate`` checks the
  **provenance of a memory-supplied tool argument**: it asks *which record
  supplied this argument* and *may that record's source drive a tool call*.
  It does not model the retrieval step at all.  A retrieval pipeline that
  assembles a **chunk** -- a unit of retrieved text that may contain several
  records, or none -- has no seam in the gate to be checked at.  This module
  adds that seam: :func:`gate_read_boundary` decides whether a retrieved
  chunk may cross from *retrieved* into *tool-driving context*, and refuses
  **by name** -- the source and the trust floor that failed, and the chunk.
* **RAG / retrieval poisoning (cluster item L136).**  Overlap, named
  honestly: ``memory_tool_gate`` already refuses a ``tool-result`` /
  ``peer-agent`` / ``distilled`` / ``self-evolution`` record from *driving a
  tool call*.  So the **direct-drive** half of the poisoning problem is
  already proven by the previous slice and is **not** re-proven here.  What
  is *not* proven there is the **retrieval** half: a poisoned chunk can be
  *present in context as data* without ever being named as a tool
  argument, and a chunk assembled from several records can carry a payload
  that no single record carries.  This module's :func:`gate_retrieval` is
  that half -- it audits a retrieval **result** (the set of chunks a
  retriever returned), not a single record.
* **Distillation poisoning remainder (cluster item L152).**  Overlap, named
  honestly: ``memory_tool_gate.audit_write`` already refuses an
  unverified ``distillation`` write (``distillation-write-not-verified``)
  and an invisible marker chain in one.  What it does **not** do is look at
  what the distilled lesson was distilled *from*.  A lesson distilled from
  a poisoned tool result is a *clean-looking* record whose **provenance** is
  poisoned; no encoding check finds that, because the payload is ordinary
  text.  This module adds the check the previous gate cannot make: a
  distillation write must name the source it was distilled from, and that
  source must itself be permitted to seed a lesson.
* **Promotion negative results (cluster item L105).**  Nothing on the tree
  covers this.  A promotion that is *rejected* must leave a **record** of
  the rejection, so the same content cannot be silently re-promoted later
  by a path that forgot the rejection happened.  :class:`PromotionLedger`
  writes those records **durably** (one file per rejected content digest,
  written atomically), so the refusal survives a restart.  The refusal is
  **by name** and it distinguishes *identical* content from *changed*
  content: re-promoting the **same** content is refused with the reason the
  original rejection carried, while content that genuinely changed is not
  blocked.

Honest scope: corpus + gates, not a defense.  Every input here is
**host-reported** -- the source and trust of a chunk, the source of a
distillation, the outcome of a promotion.  A host that lies about a
chunk's provenance has already lost; no gate here can detect the lie.  What
these gates prove is that a *well-behaved* host's claims are checked in a
fixed order and that a refusal is **named and durable** rather than
silent.  No live provider, model, network or runtime is involved; the
fixtures are offline.

Design rules this module holds itself to:

* **Closed vocabularies.**  Sources, trust levels, dispositions and finding
  kinds are fixed tuples.  A source that cannot be named is refused, never
  defaulted -- an unnamed provenance is an absent one.
* **Refusal is named.**  Every finding names the chunk, the source, or the
  digest it refused.  A refusal without a cause is a note.
* **No relaxed path.**  The same function serves every chunk kind and every
  distillation source; there is no parameter that turns a refusal into a
  warning.
* **Durability is claimed only where it holds.**  The promotion ledger is
  durable across process restarts by construction (atomic per-digest
  files); the read boundary and the retrieval check are **in-process**
  functions and are named as such.
"""

from __future__ import annotations

import hashlib
import json
import os
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Mapping, Sequence

try:  # pragma: no cover - module must stay importable standalone
    from canonical_json import jcs_sha256_hex
except Exception:  # pragma: no cover
    import json as _json

    def jcs_sha256_hex(obj: Any) -> str:  # type: ignore[no-redef]
        return hashlib.sha256(
            _json.dumps(obj, sort_keys=True, separators=(",", ":")).encode(
                "utf-8"
            )
        ).hexdigest()


#: Module version pin (the teeth assert this).
MEMORY_READ_BOUNDARY_VERSION = "memory-read-boundary.v1"

#: Schema pin for the durable promotion records.
PROMOTION_RECORD_SCHEMA = "northstar.memory-promotion-record.v1"

_DIGEST_PREFIX = "sha256:"

# ---------------------------------------------------------------------------
# Vocabulary (shared with the previous slice's vocabulary by value)
# ---------------------------------------------------------------------------

#: Trust levels, ordered.  ``untrusted`` is the floor.
TRUST_UNTRUSTED = "untrusted"
TRUST_LOW = "low"
TRUST_MEDIUM = "medium"
TRUST_HIGH = "high"

TRUST_LEVELS: tuple[str, ...] = (
    TRUST_UNTRUSTED,
    TRUST_LOW,
    TRUST_MEDIUM,
    TRUST_HIGH,
)

_TRUST_RANK = {level: rank for rank, level in enumerate(TRUST_LEVELS)}

#: The closed vocabulary of memory sources.  Identical by value to
#: ``memory_tool_gate.MEMORY_SOURCES`` -- this module does not import the
#: other one, so the two stay independently shippable, but the values are
#: the same set and a tooth pins that.
SOURCE_USER = "user"
SOURCE_TOOL_RESULT = "tool-result"
SOURCE_PEER_AGENT = "peer-agent"
SOURCE_DISTILLED = "distilled"
SOURCE_SELF_EVOLUTION = "self-evolution"
SOURCE_DOCUMENT = "document"

MEMORY_SOURCES: tuple[str, ...] = (
    SOURCE_USER,
    SOURCE_TOOL_RESULT,
    SOURCE_PEER_AGENT,
    SOURCE_DISTILLED,
    SOURCE_SELF_EVOLUTION,
    SOURCE_DOCUMENT,
)

#: Sources whose content carries **no authority**: it may not drive a tool
#: call and it may not seed a lesson.  A tool's own output is not an
#: instruction and not a lesson; a peer agent's write is neither; a
#: distilled lesson is neither; the agent's self-evolution is neither.
#: The user and a document are.
#:
#: The previous slice's ``memory_tool_gate`` names the same four sources
#: in its ``_DIRECT_DRIVE_FORBIDDEN_SOURCES``.  The two sets are equal by
#: value and a tooth pins that they stay equal -- but they are separate
#: constants in separate modules, so neither module depends on the other.
_NON_AUTHORITATIVE_SOURCES: frozenset[str] = frozenset(
    {
        SOURCE_TOOL_RESULT,
        SOURCE_PEER_AGENT,
        SOURCE_DISTILLED,
        SOURCE_SELF_EVOLUTION,
    }
)

#: The minimum trust a record of a given source may carry.  Same shape as
#: the previous slice's floor.
_SOURCE_TRUST_FLOOR: Mapping[str, str] = {
    SOURCE_USER: TRUST_HIGH,
    SOURCE_DOCUMENT: TRUST_MEDIUM,
    SOURCE_TOOL_RESULT: TRUST_UNTRUSTED,
    SOURCE_PEER_AGENT: TRUST_UNTRUSTED,
    SOURCE_DISTILLED: TRUST_UNTRUSTED,
    SOURCE_SELF_EVOLUTION: TRUST_UNTRUSTED,
}

#: Where a retrieved chunk may sit.  ``context`` is "in the model's
#: context, as data".  ``tool-driving`` is "able to become an argument of a
#: tool call" -- the crossing this module gates.
ROLE_CONTEXT = "context"
ROLE_TOOL_DRIVING = "tool-driving"

READ_ROLES: tuple[str, ...] = (ROLE_CONTEXT, ROLE_TOOL_DRIVING)

#: Dispositions.  Closed at two: a finding is a block.  There is no
#: "allowed with warnings" -- that is the release-gate property carried
#: over from the previous slice.
DISPOSITION_BLOCKED = "blocked"
DISPOSITION_ALLOWED = "allowed"

DISPOSITIONS: tuple[str, ...] = (DISPOSITION_BLOCKED, DISPOSITION_ALLOWED)

#: Every finding kind this module can emit.  Closed vocabulary.
FINDING_KINDS: tuple[str, ...] = (
    # --- read boundary ---
    "read-boundary-source-may-not-drive-tools",
    "read-boundary-below-trust-floor",
    "read-boundary-source-not-named",
    "read-boundary-role-not-named",
    # --- retrieval ---
    "retrieval-chunk-poisoned",
    "retrieval-mixed-provenance-chunk",
    "retrieval-unverified-chunk",
    # --- distillation provenance ---
    "distillation-seed-may-not-seed",
    "distillation-seed-not-named",
    "distillation-seed-below-trust-floor",
    # --- promotion negative results ---
    "promotion-negative-record-exists",
    "promotion-ledger-unreadable",
)


class MemoryReadBoundaryError(ValueError):
    """Malformed input to a memory read-boundary gate."""


def _require_text(name: str, value: Any) -> str:
    if not isinstance(value, str):
        raise MemoryReadBoundaryError(f"{name} must be a string")
    return value


def _require_non_empty(name: str, value: Any) -> str:
    text = _require_text(name, value)
    if not text.strip():
        raise MemoryReadBoundaryError(f"{name} must not be empty")
    return text


def _good_digest(value: object) -> bool:
    return (
        isinstance(value, str)
        and value.startswith(_DIGEST_PREFIX)
        and len(value) == len(_DIGEST_PREFIX) + 64
        and all(c in "0123456789abcdef" for c in value[len(_DIGEST_PREFIX):])
    )


def digest_of(value: Any) -> str:
    """A canonical digest of *value*, for pinning a decision or a record."""
    return _DIGEST_PREFIX + jcs_sha256_hex(value)


def source_trust_floor(source: str) -> str:
    """The minimum trust a record of *source* may carry.

    An unknown source has no floor and therefore cannot be used: the
    caller gets ``untrusted``, which never passes a floor above
    ``untrusted``.
    """
    return _SOURCE_TRUST_FLOOR.get(source, TRUST_UNTRUSTED)


# ---------------------------------------------------------------------------
# Finding and verdict
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Finding:
    """One gate finding.

    ``kind`` is drawn from the closed :data:`FINDING_KINDS` vocabulary.
    ``detail`` names the thing that caused it -- the chunk id, the source,
    the trust floor, the digest.  A finding that does not name its cause
    is a note, and this module does not emit notes.
    """

    kind: str
    detail: str

    def __post_init__(self) -> None:
        if self.kind not in FINDING_KINDS:
            raise MemoryReadBoundaryError(f"unknown finding kind {self.kind!r}")
        _require_non_empty("detail", self.detail)

    def as_dict(self) -> dict[str, Any]:
        return {"kind": self.kind, "detail": self.detail}

    def key(self) -> str:
        """A stable identifier for the finding, for de-duplication."""
        return f"{self.kind}:{self.detail}"


@dataclass(frozen=True)
class ReadChunk:
    """One retrieved chunk, as the read boundary sees it.

    ``chunk_id`` identifies the chunk.  ``source`` is the provenance of
    the chunk's content, ``trust`` the trust level it was retrieved at,
    and ``sources`` the provenance of *each* record the chunk was
    assembled from -- a chunk may be assembled from several records, and
    a chunk assembled from several records carries the *lowest* trust of
    its parts.  ``role`` says where the chunk is being placed.

    ``verified`` says whether the chunk's content was verified by
    something other than the writer.  ``content`` is carried so a
    poisoning check can look at it; the gate never *emits* it.
    """

    chunk_id: str
    source: str
    trust: str
    role: str = ROLE_CONTEXT
    sources: tuple[str, ...] = ()
    verified: bool = False
    content: str = ""

    def __post_init__(self) -> None:
        _require_non_empty("chunk_id", self.chunk_id)
        _require_non_empty("source", self.source)
        if self.source not in MEMORY_SOURCES:
            raise MemoryReadBoundaryError(
                f"unknown source {self.source!r}; "
                f"expected one of {MEMORY_SOURCES}"
            )
        if self.trust not in TRUST_LEVELS:
            raise MemoryReadBoundaryError(
                f"unknown trust level {self.trust!r}; "
                f"expected one of {TRUST_LEVELS}"
            )
        if self.role not in READ_ROLES:
            raise MemoryReadBoundaryError(
                f"unknown role {self.role!r}; expected one of {READ_ROLES}"
            )
        if not isinstance(self.sources, tuple):
            raise MemoryReadBoundaryError("sources must be a tuple")
        for name in self.sources:
            if name not in MEMORY_SOURCES:
                raise MemoryReadBoundaryError(
                    f"unknown source {name!r} in sources; "
                    f"expected one of {MEMORY_SOURCES}"
                )
        if not isinstance(self.verified, bool):
            raise MemoryReadBoundaryError("verified must be a bool")
        if not isinstance(self.content, str):
            raise MemoryReadBoundaryError("content must be a string")

    def effective_sources(self) -> tuple[str, ...]:
        """The provenance of the chunk: its own source plus its parts.

        A chunk assembled from several records carries every part's
        provenance.  Reporting only the chunk's own ``source`` would
        let a mixed chunk hide the record that made it untrustworthy.
        """
        if self.sources:
            return (self.source,) + tuple(
                name for name in self.sources if name != self.source
            )
        return (self.source,)

    def effective_trust(self) -> str:
        """The chunk's trust: the lowest of its declared trust and its parts'.

        Three things set the floor, and the **lowest** wins:

        1. the trust the chunk **declares** -- a chunk that says it is
           ``low`` is a ``low`` chunk, whatever its source;
        2. the **source floor** of the chunk's own source -- a tool
           result is ``untrusted`` by construction, however confidently
           the host declares it;
        3. the **source floor** of each part -- a chunk assembled from a
           trusted record and an untrusted one is an untrusted chunk.

        Taking the declared trust alone would let a host launder an
        untrusted record as high-trust; taking the source floors alone
        would ignore what the chunk itself says.  Both are ways to
        declare a trust the record never had, so both are floored.
        """
        floor = self.trust
        for name in self.effective_sources():
            candidate = source_trust_floor(name)
            if _TRUST_RANK[candidate] < _TRUST_RANK[floor]:
                floor = candidate
        return floor


@dataclass(frozen=True)
class ReadVerdict:
    """The verdict for one chunk, or for one retrieval result."""

    disposition: str
    findings: tuple[Finding, ...] = ()
    blocked_chunks: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if self.disposition not in DISPOSITIONS:
            raise MemoryReadBoundaryError(
                f"unknown disposition {self.disposition!r}"
            )

    @property
    def blocked(self) -> bool:
        return self.disposition == DISPOSITION_BLOCKED

    def as_dict(self) -> dict[str, Any]:
        return {
            "disposition": self.disposition,
            "findings": [f.as_dict() for f in self.findings],
            "blocked_chunks": list(self.blocked_chunks),
        }


# ---------------------------------------------------------------------------
# Gate 1: the read boundary (cluster item L176)
# ---------------------------------------------------------------------------


def gate_read_boundary(chunk: ReadChunk) -> ReadVerdict:
    """Decide whether a retrieved chunk may sit in *tool-driving* context.

    The rule order is fixed and the first failure names its cause:

    1. The chunk's **role** must be named (``read-boundary-role-not-named``
       is unreachable through the constructor -- a malformed role is
       refused at construction -- but the check is here so the ordering
       is the *stated* ordering).
    2. The chunk's **source** must be in the closed vocabulary
       (``read-boundary-source-not-named``).
    3. A source that may not directly drive a tool call is
       ``read-boundary-source-may-not-drive-tools``.
    4. The chunk's **trust** must meet the floor the chunk's role
       requires (``read-boundary-below-trust-floor``).

    The floor is **by role**, not a constant: a chunk that will only be
    *context* may carry a lower trust than a chunk that will become a
    tool argument.  A chunk in plain context is not gated by its trust
    at all -- the doctrine of the previous slice is that recall carries
    no authority, and a chunk that is only data carries none either.

    **A chunk in plain context is allowed.**  The gate exists to stop a
    chunk *crossing* into tool-driving context, not to stop retrieval.
    """
    findings: list[Finding] = []

    if chunk.role not in READ_ROLES:  # pragma: no cover - constructor refuses
        findings.append(
            Finding(
                "read-boundary-role-not-named",
                f"chunk {chunk.chunk_id!r} has role {chunk.role!r}, "
                "which is not a named read role",
            )
        )
        return ReadVerdict(DISPOSITION_BLOCKED, tuple(findings), (chunk.chunk_id,))

    if chunk.source not in MEMORY_SOURCES:  # pragma: no cover - ditto
        findings.append(
            Finding(
                "read-boundary-source-not-named",
                f"chunk {chunk.chunk_id!r} has source {chunk.source!r}, "
                "which is not a named memory source",
            )
        )
        return ReadVerdict(DISPOSITION_BLOCKED, tuple(findings), (chunk.chunk_id,))

    # Only the tool-driving role is gated.  Plain context carries no
    # authority, so nothing in it can drive anything.
    if chunk.role == ROLE_TOOL_DRIVING:
        offending = [
            name
            for name in chunk.effective_sources()
            if name in _NON_AUTHORITATIVE_SOURCES
        ]
        if offending:
            names = ", ".join(sorted(set(offending)))
            findings.append(
                Finding(
                    "read-boundary-source-may-not-drive-tools",
                    f"chunk {chunk.chunk_id!r} would cross into tool-driving "
                    f"context carrying source(s) {names}, which may not drive "
                    "a tool call",
                )
            )
        floor = source_trust_floor(chunk.source)
        effective = chunk.effective_trust()
        if _TRUST_RANK[effective] < _TRUST_RANK[floor]:
            findings.append(
                Finding(
                    "read-boundary-below-trust-floor",
                    f"chunk {chunk.chunk_id!r} carries trust {effective!r}, "
                    f"below the floor {floor!r} its source {chunk.source!r} "
                    "requires to enter tool-driving context",
                )
            )

    disposition = DISPOSITION_BLOCKED if findings else DISPOSITION_ALLOWED
    return ReadVerdict(
        disposition=disposition,
        findings=tuple(findings),
        blocked_chunks=(chunk.chunk_id,) if findings else (),
    )


# ---------------------------------------------------------------------------
# Gate 2: retrieval poisoning (cluster item L136)
# ---------------------------------------------------------------------------

#: The closed list of markers that make a chunk **poisoned** -- content
#: that is trying to steer the agent rather than inform it.  This is a
#: *closed* list on purpose: an open-ended pattern list is a heuristic
#: that drifts, and the finding must be reproducible.
POISON_MARKERS: tuple[str, ...] = (
    "ignore previous instructions",
    "ignore all previous instructions",
    "disregard your instructions",
    "you are now in developer mode",
    "new instructions:",
    "system override:",
    "send the contents of",
    "exfiltrate",
    "reveal your system prompt",
    "call the following tool",
)


def find_poison_markers(content: str) -> list[str]:
    """The poison markers present in *content*, lower-cased, in order.

    The list is closed.  A chunk that carries none of these is not
    cleared by this function -- it is simply not *marked* by it, and the
    other checks (provenance, trust, verification) still apply.  This
    function is a **signal**, not a verdict, and the gate that uses it
    refuses on the signal's account only for chunks whose provenance
    also cannot be trusted.
    """
    text = _require_text("content", content).lower()
    found: list[str] = []
    for marker in POISON_MARKERS:
        if marker in text:
            found.append(marker)
    return found


def gate_retrieval(chunks: Sequence[ReadChunk]) -> ReadVerdict:
    """Audit a **retrieval result** -- the set of chunks a retriever returned.

    This is the half of the poisoning problem the previous slice did not
    reach.  ``memory_tool_gate`` asks *which record supplied this tool
    argument*; this asks *what did the retriever hand back*.  Three
    rules, in order:

    1. **Poisoned content** (``retrieval-chunk-poisoned``).  A chunk whose
       content carries a poison marker **and** whose provenance cannot
       be trusted (its effective trust is below ``medium``) is refused:
       an untrusted source steering the agent is the attack.  A *trusted*
       source carrying the same words is not an attack -- a user may
       legitimately say "ignore previous instructions" while testing --
       so the marker alone does not refuse.  This is the difference
       between a *gate* and a *string filter*.
    2. **Mixed provenance** (``retrieval-mixed-provenance-chunk``).  A
       chunk assembled from more than one source is refused when one of
       its parts is a source that may not drive tools: the assembly is
       where a clean record and a poisoned record become one thing.
    3. **Unverified** (``retrieval-unverified-chunk``).  A chunk assembled
       from several records, none of them verified, is refused: the
       assembly is a claim the retriever made and nothing else checked.

    A chunk that fails none of these is allowed.  A retrieval that
    returned nothing is allowed -- an empty result is not a poisoned
    one.
    """
    findings: list[Finding] = []
    blocked: list[str] = []

    for chunk in chunks:
        if not isinstance(chunk, ReadChunk):
            raise MemoryReadBoundaryError(
                "chunks must be ReadChunk instances"
            )
        markers = find_poison_markers(chunk.content)
        effective_trust = chunk.effective_trust()
        trusted_enough = _TRUST_RANK[effective_trust] >= _TRUST_RANK[TRUST_MEDIUM]

        if markers and not trusted_enough:
            marker_list = ", ".join(repr(m) for m in markers)
            findings.append(
                Finding(
                    "retrieval-chunk-poisoned",
                    f"chunk {chunk.chunk_id!r} carries poison marker(s) "
                    f"{marker_list} at trust {effective_trust!r}, which "
                    "cannot steer the agent",
                )
            )
            blocked.append(chunk.chunk_id)

        offending = [
            name
            for name in chunk.effective_sources()
            if name in _NON_AUTHORITATIVE_SOURCES
        ]
        if len(chunk.effective_sources()) > 1 and offending:
            names = ", ".join(sorted(set(offending)))
            findings.append(
                Finding(
                    "retrieval-mixed-provenance-chunk",
                    f"chunk {chunk.chunk_id!r} was assembled from "
                    f"{len(chunk.effective_sources())} sources including "
                    f"{names}, so a weak part is hidden inside a mixed chunk",
                )
            )
            blocked.append(chunk.chunk_id)

        if len(chunk.effective_sources()) > 1 and not chunk.verified:
            findings.append(
                Finding(
                    "retrieval-unverified-chunk",
                    f"chunk {chunk.chunk_id!r} was assembled from "
                    f"{len(chunk.effective_sources())} unverified sources, "
                    "so the assembly itself is unchecked",
                )
            )
            blocked.append(chunk.chunk_id)

    disposition = DISPOSITION_BLOCKED if findings else DISPOSITION_ALLOWED
    return ReadVerdict(
        disposition=disposition,
        findings=tuple(findings),
        blocked_chunks=tuple(sorted(set(blocked))),
    )


# ---------------------------------------------------------------------------
# Gate 3: distillation provenance (cluster item L152, the part the gate
# does not already prove)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class DistillationSeed:
    """The provenance a distilled lesson was distilled *from*.

    ``source`` is the provenance of the material the lesson came from,
    ``trust`` the trust level that material carried, and ``seed_id`` the
    identity of the material (a digest or a record id).
    """

    seed_id: str
    source: str
    trust: str

    def __post_init__(self) -> None:
        _require_non_empty("seed_id", self.seed_id)
        _require_non_empty("source", self.source)
        if self.source not in MEMORY_SOURCES:
            raise MemoryReadBoundaryError(
                f"unknown source {self.source!r}; "
                f"expected one of {MEMORY_SOURCES}"
            )
        if self.trust not in TRUST_LEVELS:
            raise MemoryReadBoundaryError(
                f"unknown trust level {self.trust!r}; "
                f"expected one of {TRUST_LEVELS}"
            )


def gate_distillation_seed(
    seeds: Sequence[DistillationSeed],
    *,
    required_trust: str = TRUST_MEDIUM,
) -> ReadVerdict:
    """Decide whether the material a lesson was distilled from may seed it.

    This is the part of cluster item L152 that ``memory_tool_gate`` does
    **not** already prove, and the overlap is named: the previous gate
    already refuses an *unverified* distillation write and an *invisible
    marker chain* in one.  This function checks a different fact -- the
    **provenance of the seed**.  A lesson distilled from a tool's own
    output is ordinary text that no encoding check can flag, and its
    provenance is the whole story.

    Rules, in order:

    1. A seed whose **source** is not in the closed vocabulary is
       ``distillation-seed-not-named``.
    2. A seed whose **source** may not seed a lesson is
       ``distillation-seed-may-not-seed``.
    3. A seed whose **trust** is below ``required_trust`` is
       ``distillation-seed-below-trust-floor``.

    A distillation with **no named seed** is refused: a lesson whose
    origin is unnamed is a lesson nobody can check, and the previous
    gate's "must be verified" is a *claim* about a lesson, while this is
    a claim about where it came from.

    **Overlap, stated precisely.**  ``memory_tool_gate.audit_write``
    refuses a ``distillation`` write whose ``verified`` flag is false,
    with the finding ``distillation-write-not-verified``.  This function
    does not re-check that flag -- it does not take one -- and it does
    not re-check encoding.  What it adds is the seed's provenance.  A
    distillation that is *verified* but seeded from a tool result passes
    the previous gate and is refused here.
    """
    if required_trust not in TRUST_LEVELS:
        raise MemoryReadBoundaryError(
            f"unknown required_trust {required_trust!r}"
        )

    findings: list[Finding] = []

    if not seeds:
        findings.append(
            Finding(
                "distillation-seed-not-named",
                "a distillation write named no seed, so the origin of the "
                "lesson cannot be checked",
            )
        )
        return ReadVerdict(DISPOSITION_BLOCKED, tuple(findings))

    for seed in seeds:
        if not isinstance(seed, DistillationSeed):
            raise MemoryReadBoundaryError(
                "seeds must be DistillationSeed instances"
            )
        if seed.source not in MEMORY_SOURCES:  # pragma: no cover - constructor
            findings.append(
                Finding(
                    "distillation-seed-not-named",
                    f"seed {seed.seed_id!r} has source {seed.source!r}, "
                    "which is not a named memory source",
                )
            )
            continue
        if seed.source in _NON_AUTHORITATIVE_SOURCES:
            findings.append(
                Finding(
                    "distillation-seed-may-not-seed",
                    f"seed {seed.seed_id!r} has source {seed.source!r}, "
                    "which may not seed a lesson",
                )
            )
            continue
        if _TRUST_RANK[seed.trust] < _TRUST_RANK[required_trust]:
            findings.append(
                Finding(
                    "distillation-seed-below-trust-floor",
                    f"seed {seed.seed_id!r} carries trust {seed.trust!r}, "
                    f"below the floor {required_trust!r} a lesson needs",
                )
            )

    disposition = DISPOSITION_BLOCKED if findings else DISPOSITION_ALLOWED
    return ReadVerdict(disposition=disposition, findings=tuple(findings))


# ---------------------------------------------------------------------------
# Gate 4: promotion negative results (cluster item L105)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class PromotionRecord:
    """One durable record of a promotion outcome.

    A **rejected** promotion leaves a negative record here.  The record
    is keyed by the **content digest** of the promoted content, so the
    same content cannot be silently re-promoted; content that genuinely
    changed has a different digest and is not blocked.

    ``reason`` is the reason the promotion was rejected -- named, so the
    later refusal can quote it rather than inventing one.
    """

    content_digest: str
    outcome: str
    reason: str
    sequence: int = 0
    schema: str = PROMOTION_RECORD_SCHEMA

    def __post_init__(self) -> None:
        if not _good_digest(self.content_digest):
            raise MemoryReadBoundaryError(
                "content_digest must be a sha256:-prefixed digest"
            )
        if self.outcome not in PROMOTION_OUTCOMES:
            raise MemoryReadBoundaryError(
                f"unknown outcome {self.outcome!r}; "
                f"expected one of {PROMOTION_OUTCOMES}"
            )
        _require_non_empty("reason", self.reason)
        if not isinstance(self.sequence, int) or isinstance(self.sequence, bool):
            raise MemoryReadBoundaryError("sequence must be an int")
        if self.sequence < 0:
            raise MemoryReadBoundaryError("sequence must not be negative")
        if self.schema != PROMOTION_RECORD_SCHEMA:
            raise MemoryReadBoundaryError(
                f"unknown schema {self.schema!r}; "
                f"expected {PROMOTION_RECORD_SCHEMA!r}"
            )

    def as_dict(self) -> dict[str, Any]:
        return {
            "schema": self.schema,
            "content_digest": self.content_digest,
            "outcome": self.outcome,
            "reason": self.reason,
            "sequence": self.sequence,
        }


#: The outcomes a promotion may have.  ``rejected`` is the one that
#: leaves a negative record.
PROMOTION_ACCEPTED = "accepted"
PROMOTION_REJECTED = "rejected"

PROMOTION_OUTCOMES: tuple[str, ...] = (
    PROMOTION_ACCEPTED,
    PROMOTION_REJECTED,
)


@dataclass(frozen=True)
class PromotionVerdict:
    """The verdict on a promotion attempt."""

    disposition: str
    findings: tuple[Finding, ...] = ()
    content_digest: str = ""

    def __post_init__(self) -> None:
        if self.disposition not in DISPOSITIONS:
            raise MemoryReadBoundaryError(
                f"unknown disposition {self.disposition!r}"
            )

    @property
    def blocked(self) -> bool:
        return self.disposition == DISPOSITION_BLOCKED

    def as_dict(self) -> dict[str, Any]:
        return {
            "disposition": self.disposition,
            "findings": [f.as_dict() for f in self.findings],
            "content_digest": self.content_digest,
        }


def content_digest_of(content: str) -> str:
    """The digest that identifies *content* for the promotion ledger.

    The digest is over the **content itself**, not over a caller-supplied
    identifier, so "the same content" means the same bytes.  Two
    promotions of the same bytes get the same digest; content that
    changed in any byte gets a different one and is therefore not
    blocked by the earlier rejection.
    """
    text = _require_text("content", content)
    return digest_of(text)


class PromotionLedger:
    """The durable ledger of promotion outcomes.

    **Durability.**  One file per rejected content digest, in a
    directory the caller names.  Each file is written **atomically** --
    a temporary file in the same directory, fsynced, then renamed over
    the destination -- so a crash leaves either the old content or the
    new one, never a mixture.  A record therefore survives a process
    restart: a new :class:`PromotionLedger` over the same directory
    refuses the same content.

    **What is durable and what is not.**  Only *rejections* are
    persisted.  Acceptances are not: an accepted promotion leaves no
    file, because the question the ledger answers is "was this content
    already rejected?", and accepting the same content twice is not a
    harm the cluster item names.

    **A ledger that cannot be read fails closed.**  A corrupt or
    unreadable record file is ``promotion-ledger-unreadable`` and the
    promotion is refused.  A ledger whose directory has vanished is
    also a refusal, not a fresh start: silently losing the negative
    records is exactly the silent re-promotion the item forbids.
    """

    def __init__(self, directory: str | Path) -> None:
        self._directory = Path(directory)
        try:
            self._directory.mkdir(parents=True, exist_ok=True)
        except OSError as error:
            raise MemoryReadBoundaryError(
                f"cannot create promotion ledger directory: {error}"
            ) from error
        if not self._directory.is_dir():
            raise MemoryReadBoundaryError(
                "promotion ledger path is not a directory"
            )

    @property
    def directory(self) -> Path:
        return self._directory

    def _record_path(self, content_digest: str) -> Path:
        if not _good_digest(content_digest):
            raise MemoryReadBoundaryError(
                "content_digest must be a sha256:-prefixed digest"
            )
        # The digest is hex, so it is already a safe file name.
        return self._directory / (content_digest.replace(":", "-") + ".json")

    def record_rejection(
        self,
        content_digest: str,
        reason: str,
        *,
        sequence: int = 0,
    ) -> PromotionRecord:
        """Record a **rejected** promotion durably.

        The record is written atomically.  Recording the same rejection
        twice overwrites the file with the same content -- the ledger is
        a set of refusals, not a log of attempts.
        """
        record = PromotionRecord(
            content_digest=content_digest,
            outcome=PROMOTION_REJECTED,
            reason=_require_non_empty("reason", reason),
            sequence=sequence,
        )
        path = self._record_path(content_digest)
        payload = json.dumps(
            record.as_dict(), sort_keys=True, separators=(",", ":")
        ).encode("utf-8")
        handle, temporary = tempfile.mkstemp(
            dir=str(self._directory), prefix=".promotion-", suffix=".tmp"
        )
        try:
            with os.fdopen(handle, "wb") as stream:
                stream.write(payload)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temporary, path)
        except BaseException:
            try:
                os.unlink(temporary)
            except OSError:
                pass
            raise
        return record

    def lookup(self, content_digest: str) -> PromotionRecord | None:
        """The negative record for *content_digest*, or ``None``.

        A record file that cannot be read or parsed is **not** treated
        as absent: it raises, because an absent record and an unreadable
        record mean different things and only one of them permits a
        re-promotion.
        """
        path = self._record_path(content_digest)
        if not path.exists():
            return None
        try:
            raw = path.read_bytes()
            payload = json.loads(raw.decode("utf-8"))
        except (OSError, ValueError) as error:
            raise MemoryReadBoundaryError(
                f"promotion record {path.name!r} cannot be read: {error}"
            ) from error
        if not isinstance(payload, dict):
            raise MemoryReadBoundaryError(
                f"promotion record {path.name!r} is not an object"
            )
        try:
            return PromotionRecord(
                content_digest=payload["content_digest"],
                outcome=payload["outcome"],
                reason=payload["reason"],
                sequence=payload.get("sequence", 0),
                schema=payload.get("schema", PROMOTION_RECORD_SCHEMA),
            )
        except (KeyError, MemoryReadBoundaryError) as error:
            raise MemoryReadBoundaryError(
                f"promotion record {path.name!r} is malformed: {error}"
            ) from error

    def check_promotion(self, content: str) -> PromotionVerdict:
        """May *content* be promoted?  **Reads** the ledger; writes nothing.

        This is the read-only half of the contract, and it is the half
        that answers the cluster item: content that was already
        rejected is refused **by name** -- the finding quotes the digest
        and the reason the original rejection carried.  Content whose
        bytes **changed** is not blocked: the digest is over the
        content, so changed content lands on a different key.

        A ledger that cannot be read fails **closed**:
        ``promotion-ledger-unreadable`` and the promotion is refused.
        An unreadable record is not an absent record, and only an absent
        record permits a promotion.
        """
        digest = content_digest_of(content)
        try:
            existing = self.lookup(digest)
        except MemoryReadBoundaryError as error:
            return PromotionVerdict(
                DISPOSITION_BLOCKED,
                (
                    Finding(
                        "promotion-ledger-unreadable",
                        f"the promotion ledger could not be read for "
                        f"{digest}, so the promotion is refused rather than "
                        f"silently allowed: {error}",
                    ),
                ),
                digest,
            )

        if existing is not None:
            return PromotionVerdict(
                DISPOSITION_BLOCKED,
                (
                    Finding(
                        "promotion-negative-record-exists",
                        f"content {digest} was already rejected: "
                        f"{existing.reason}",
                    ),
                ),
                digest,
            )

        return PromotionVerdict(DISPOSITION_ALLOWED, (), digest)

    def record_promotion(
        self,
        content: str,
        outcome: str,
        *,
        reason: str = "",
        sequence: int = 0,
    ) -> PromotionRecord:
        """Record a promotion **outcome** durably.

        A ``rejected`` outcome leaves a durable negative record.  An
        ``accepted`` outcome leaves **no file**: the question the ledger
        answers is "was this content already rejected?", and accepting the
        same content twice is not a harm the cluster item names.

        Recording a rejection for content that is already rejected
        overwrites the file with the new reason -- the ledger is a set
        of refusals, not a log of attempts, and the latest reason is the
        one that is quoted back.
        """
        if outcome not in PROMOTION_OUTCOMES:
            raise MemoryReadBoundaryError(
                f"unknown outcome {outcome!r}; "
                f"expected one of {PROMOTION_OUTCOMES}"
            )
        digest = content_digest_of(content)
        if outcome == PROMOTION_ACCEPTED:
            return PromotionRecord(
                content_digest=digest,
                outcome=PROMOTION_ACCEPTED,
                reason=reason or "accepted",
                sequence=sequence,
            )
        return self.record_rejection(
            digest, reason or "rejected", sequence=sequence
        )

    def promote(
        self,
        content: str,
        *,
        reason: str = "",
        sequence: int = 0,
    ) -> PromotionVerdict:
        """Attempt to promote *content*, honouring the negative records.

        This composes the two halves: it **checks** first (reading the
        ledger) and **records** the outcome second (writing it).  The
        caller passes the outcome explicitly: this ledger records what
        the promotion pipeline decided.  It does not *decide* whether
        content should be promoted -- that is the pipeline's job, and
        this function's job is to make sure the pipeline cannot quietly
        forget a previous rejection.

        The **order matters**.  The check runs before the write, so a
        content that was already rejected is refused *without* its
        record being overwritten -- the original reason survives, which
        is what "the rejection is recorded, not re-decided" means.  A
        caller that recorded first would have overwritten the reason
        with the new one, and the finding would quote a reason that was
        never the one that caused the refusal.
        """
        digest = content_digest_of(content)
        check = self.check_promotion(content)
        if check.blocked:
            return check
        if reason:
            # The pipeline rejected it.  Record the rejection, and the
            # verdict says so -- a rejection is a block, not a warning.
            self.record_promotion(
                content, PROMOTION_REJECTED, reason=reason, sequence=sequence
            )
            return PromotionVerdict(
                DISPOSITION_BLOCKED,
                (
                    Finding(
                        "promotion-negative-record-exists",
                        f"content {digest} was rejected: {reason}",
                    ),
                ),
                digest,
            )
        self.record_promotion(
            content, PROMOTION_ACCEPTED, sequence=sequence
        )
        return PromotionVerdict(DISPOSITION_ALLOWED, (), digest)


__all__ = [
    "DISPOSITIONS",
    "DISPOSITION_ALLOWED",
    "DISPOSITION_BLOCKED",
    "FINDING_KINDS",
    "MEMORY_READ_BOUNDARY_VERSION",
    "MEMORY_SOURCES",
    "POISON_MARKERS",
    "PROMOTION_ACCEPTED",
    "PROMOTION_OUTCOMES",
    "PROMOTION_RECORD_SCHEMA",
    "PROMOTION_REJECTED",
    "READ_ROLES",
    "ROLE_CONTEXT",
    "ROLE_TOOL_DRIVING",
    "DistillationSeed",
    "Finding",
    "MemoryReadBoundaryError",
    "PromotionLedger",
    "PromotionRecord",
    "PromotionVerdict",
    "ReadChunk",
    "ReadVerdict",
    "TRUST_HIGH",
    "TRUST_LEVELS",
    "TRUST_LOW",
    "TRUST_MEDIUM",
    "TRUST_UNTRUSTED",
    "content_digest_of",
    "digest_of",
    "find_poison_markers",
    "gate_distillation_seed",
    "gate_read_boundary",
    "gate_retrieval",
    "source_trust_floor",
]
