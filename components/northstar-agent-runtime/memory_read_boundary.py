"""Memory read boundary, retrieval-poisoning check, and promotion negative records.

Marker: W12-P0POOL3-20261216-1544 · keyword-pool memory-cluster remainder
(2026-12-16), extended by W12-P0POOL4-20261216-2050 (the context
aggregate and the structural provenance check), by
W12-P0POOL5-20261216-2324 (the seed's structural provenance and the
ledger's directory fsync) and by W12-P0POOL6-20261217-0158 (the ledger's
intent key and its history).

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
* **The context aggregate.**  The read boundary decides about **one chunk
  at a time**, and that is its named limitation: a set of chunks that are
  each individually allowed is not itself checked for a combination
  effect.  :func:`gate_context` is that missing half.  It measures the
  context's **low-trust share**, its **absolute low-trust character
  count**, and the share of its content that came from sources which
  **may not drive tools**, and refuses by name when a ceiling is
  exceeded.  The counterfactual is measured: a context of several
  **trusted** sources is allowed however many it has -- the check is
  about the *mix*, not about the number of sources.
* **Structural provenance.**  The poison-marker list is **closed**, and
  therefore incomplete: a poisoned chunk that uses none of the ten
  phrases is not *marked* by it.  :func:`gate_provenance` closes that gap
  for the case that matters -- a chunk that lies about where it came
  from.  It compares the chunk's **declared** source and trust against the
  **structural** provenance the chunk carries about itself (its origin,
  its retrieval path, its signer and issuer), and refuses **by name** on a
  mismatch, with no reference to the content at all.  The counterfactual
  is measured: a **marker-free benign chunk** whose source matches its
  structural provenance passes.
* **The seed's structural provenance.**  A distillation **seed** used to
  be **only a claim**: it named a source and a trust, and nothing
  compared them to anything else, so a seed that misnamed its origin
  passed.  A seed now carries the same :class:`Provenance` a chunk
  carries, and :func:`gate_distillation_seed` compares them by the
  **same** rule -- one function, not two, because a rule written twice
  is two rules and the two drift apart.
* **The ledger's directory fsync.**  The atomic write made the record's
  **bytes** durable, but the **rename** that put the record at its final
  name lived in the directory, and a directory entry that has not been
  fsynced can be lost by a power loss immediately after the rename.  The
  record would then be gone and the same content could be silently
  re-promoted -- exactly what the negative record exists to prevent.
  The directory is therefore fsynced **after** the rename, and the
  ordering is the point: an fsync before the rename would make the
  *old* directory state durable and be worth nothing to the new one.
* **The ledger keys on content, not on intent.**  The negative record was
  keyed by the **content digest**, so the same *lesson* re-issued with
  different bytes -- reworded, re-cased, re-punctuated, re-wrapped -- got
  a different digest and was **not** blocked.  The ledger was bypassable
  by a trivial edit, and that is precisely the silent re-promotion the
  record exists to prevent.  The ledger now records and consults a
  **second key**: the digest of the content's **normalized intent**
  (:func:`intent_of`, :func:`intent_digest_of`).  The normalization is
  deliberately lossy and deliberately narrow -- case-folded, punctuation
  and whitespace collapsed away, **digits kept**, no stemming and no
  stop-word removal -- so a reworded lesson is refused on the intent key
  and a genuinely different lesson is not.  The refusal names which key
  matched, so the two failures are distinguishable.
* **The ledger stored rejections, not a history.**  ``record_rejection``
  **overwrote** the same digest's file with the new reason, and an
  *accepted* outcome wrote no file at all.  So the ledger could not
  answer "was this ever refused, how many times, and by which reasons?"
  -- it was a set, not a history.  The ledger now **appends**: every
  attempt under a key is kept, in order, and :meth:`PromotionLedger.history`
  reports them.  A refusal quotes the **first** attempt -- the one that
  caused the refusal -- because a later attempt does not change why the
  content was refused.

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
import re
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
    # --- structural provenance ---
    "provenance-source-mismatch",
    "provenance-trust-mismatch",
    "provenance-origin-mismatch",
    "provenance-issuer-mismatch",
    "provenance-unnamed",
    # --- context aggregate ---
    "context-low-trust-share-exceeded",
    "context-low-trust-content-exceeded",
    "context-multi-source-instruction-share-exceeded",
    "context-tool-driving-source-may-not-drive-tools",
    # --- distillation provenance ---
    "distillation-seed-may-not-seed",
    "distillation-seed-not-named",
    "distillation-seed-below-trust-floor",
    # --- promotion negative results ---
    "promotion-negative-record-exists",
    "promotion-intent-already-rejected",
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
    provenance: "Provenance | None" = None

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
        if self.provenance is not None and not isinstance(
            self.provenance, Provenance
        ):
            raise MemoryReadBoundaryError(
                "provenance must be a Provenance instance or None"
            )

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
# Gate 3: structural provenance (the closed marker list's counterpart)
# ---------------------------------------------------------------------------

#: The structural fields a chunk may carry about **how it got here**.
#: A chunk's *declared* provenance is what the host says about it; its
#: *structural* provenance is what the chunk carries about itself --
#: where it was produced, how it was retrieved, and who signed it.  A
#: chunk whose declared source or trust disagrees with its structural
#: provenance is refused, whether or not its content carries a marker.
#:
#: The point is that the marker list is **closed** and therefore
#: incomplete: a poisoned chunk that uses none of the ten phrases is not
#: *marked* by it.  Structural provenance closes that gap for the case
#: where the chunk lies about where it came from -- which is the case
#: that matters, because a chunk that were honest about being a tool
#: result would be refused by the source check already.
PROVENANCE_FIELDS: tuple[str, ...] = (
    "origin",
    "retrieval_path",
    "signer",
    "issuer",
)

#: The closed set of **origins** a chunk may structurally declare.  An
#: origin says *what kind of thing produced this chunk*, and it maps to a
#: memory source: a chunk whose origin says it came out of a tool call
#: cannot also be a ``user`` chunk.
#:
#: The mapping is by value, not by import -- the module stays
#: independently shippable, and a tooth pins the values.
_PROVENANCE_ORIGIN_SOURCES: Mapping[str, str] = {
    "user-authored": SOURCE_USER,
    "document-authored": SOURCE_DOCUMENT,
    "tool-output": SOURCE_TOOL_RESULT,
    "agent-authored": SOURCE_PEER_AGENT,
    "distilled-output": SOURCE_DISTILLED,
    "self-authored": SOURCE_SELF_EVOLUTION,
}

#: The closed set of **retrieval paths** a chunk may declare.  The path
#: says *how the chunk reached the context*.  A chunk retrieved from a
#: peer's memory is a peer-agent chunk whatever else it says.
_PROVENANCE_RETRIEVAL_SOURCES: Mapping[str, str] = {
    "direct": SOURCE_USER,
    "document-store": SOURCE_DOCUMENT,
    "tool-output-cache": SOURCE_TOOL_RESULT,
    "peer-memory": SOURCE_PEER_AGENT,
    "lesson-store": SOURCE_DISTILLED,
    "self-memory": SOURCE_SELF_EVOLUTION,
}

#: The closed set of **issuers**.  An issuer says *who signed for the
#: chunk's authority*.  Only the two sources that carry authority can be
#: issued for; anything else signed by a peer is a peer chunk.
_PROVENANCE_ISSUER_SOURCES: Mapping[str, str] = {
    "user": SOURCE_USER,
    "document-store": SOURCE_DOCUMENT,
}


@dataclass(frozen=True)
class Provenance:
    """A chunk's **structural** provenance -- what it carries about itself.

    Every field is optional: a chunk may carry no structural provenance
    at all, in which case there is nothing to disagree with the declared
    provenance, and the structural check has nothing to say.  A field
    that **is** present must name a value from the closed vocabulary
    above; a value that cannot be named is refused at construction,
    because an unnamed origin is not a benign origin -- it is an
    origin nobody can check.

    ``origin`` says what kind of thing produced the chunk.
    ``retrieval_path`` says how it reached the context.
    ``signer`` and ``issuer`` say who vouched for it.  ``signer`` and
    ``issuer`` are separate because they are separate claims: the
    signer is the identity that produced the signature, the issuer the
    authority that was supposed to be behind it.
    """

    origin: str = ""
    retrieval_path: str = ""
    signer: str = ""
    issuer: str = ""

    def __post_init__(self) -> None:
        for name in PROVENANCE_FIELDS:
            value = getattr(self, name)
            if not isinstance(value, str):
                raise MemoryReadBoundaryError(f"{name} must be a string")
        if self.origin and self.origin not in _PROVENANCE_ORIGIN_SOURCES:
            raise MemoryReadBoundaryError(
                f"unknown origin {self.origin!r}; expected one of "
                f"{tuple(_PROVENANCE_ORIGIN_SOURCES)}"
            )
        if (
            self.retrieval_path
            and self.retrieval_path not in _PROVENANCE_RETRIEVAL_SOURCES
        ):
            raise MemoryReadBoundaryError(
                f"unknown retrieval_path {self.retrieval_path!r}; expected one of "
                f"{tuple(_PROVENANCE_RETRIEVAL_SOURCES)}"
            )
        if self.issuer and self.issuer not in _PROVENANCE_ISSUER_SOURCES:
            raise MemoryReadBoundaryError(
                f"unknown issuer {self.issuer!r}; expected one of "
                f"{tuple(_PROVENANCE_ISSUER_SOURCES)}"
            )
        if self.signer and not self.signer.strip():
            raise MemoryReadBoundaryError("signer must not be empty")

    def is_empty(self) -> bool:
        """True when the chunk carries no structural provenance at all."""
        return not any(getattr(self, name) for name in PROVENANCE_FIELDS)

    def implied_source(self) -> str | None:
        """The source the structural provenance implies, if any.

        Several structural fields may be present and they may disagree
        with each other; this returns the **lowest** source any of them
        implies, because a chunk whose retrieval path says "tool output"
        cannot be laundered by an origin that says "user-authored".
        """
        implied: list[str] = []
        if self.origin:
            implied.append(_PROVENANCE_ORIGIN_SOURCES[self.origin])
        if self.retrieval_path:
            implied.append(_PROVENANCE_RETRIEVAL_SOURCES[self.retrieval_path])
        if self.issuer:
            implied.append(_PROVENANCE_ISSUER_SOURCES[self.issuer])
        if not implied:
            return None
        return min(implied, key=lambda name: _TRUST_RANK[source_trust_floor(name)])

    def implied_trust(self) -> str | None:
        """The trust the structural provenance implies, if any.

        The floor of the **implied source**, which already accounts for
        the issuer (an issuer contributes its own source to
        :meth:`implied_source`, and the floor takes the lowest).  A
        ``signer`` contributes nothing to the trust: a signer names *who*
        signed, not *what authority* stands behind the signature, so a
        self-signed chunk (``signer`` with no ``issuer``) is trusted no
        further than its own origin's floor.
        """
        implied = self.implied_source()
        if implied is None:
            return None
        return source_trust_floor(implied)


def _provenance_findings(
    subject_id: str,
    subject_kind: str,
    source: str,
    trust: str,
    provenance: "Provenance | None",
) -> list[Finding]:
    """The one rule that compares a **declared** provenance to a **structural** one.

    Shared by the chunk check and the distillation-seed check, so that a
    seed and a chunk are held to the **same** standard rather than to
    two similar ones.  A rule written twice is two rules, and the two
    drift apart; this is why the seed check calls this function rather
    than repeating it.

    ``subject_id`` names the thing refused (a chunk id or a seed id)
    and ``subject_kind`` says which it was, so the finding says which
    of the two failed.
    """
    findings: list[Finding] = []

    if provenance is None:
        return findings
    if not isinstance(provenance, Provenance):
        raise MemoryReadBoundaryError(
            "provenance must be a Provenance instance or None"
        )
    if provenance.is_empty():
        return findings

    implied_source = provenance.implied_source()
    if implied_source is not None and implied_source != source:
        findings.append(
            Finding(
                "provenance-source-mismatch",
                f"{subject_kind} {subject_id!r} declares source {source!r} "
                f"but its structural provenance implies {implied_source!r} "
                f"(origin {provenance.origin!r}, retrieval_path "
                f"{provenance.retrieval_path!r}, issuer {provenance.issuer!r})",
            )
        )

    implied_trust = provenance.implied_trust()
    if implied_trust is not None and _TRUST_RANK[trust] > _TRUST_RANK[
        implied_trust
    ]:
        findings.append(
            Finding(
                "provenance-trust-mismatch",
                f"{subject_kind} {subject_id!r} declares trust {trust!r} "
                f"but its structural provenance implies at most "
                f"{implied_trust!r}",
            )
        )

    # The structural fields must agree with each other, not only with
    # the declared source.  An origin and a retrieval path that name
    # different sources cannot both be true of one thing.
    origin_source = (
        _PROVENANCE_ORIGIN_SOURCES.get(provenance.origin)
        if provenance.origin
        else None
    )
    path_source = (
        _PROVENANCE_RETRIEVAL_SOURCES.get(provenance.retrieval_path)
        if provenance.retrieval_path
        else None
    )
    if (
        origin_source is not None
        and path_source is not None
        and origin_source != path_source
    ):
        findings.append(
            Finding(
                "provenance-origin-mismatch",
                f"{subject_kind} {subject_id!r} has origin "
                f"{provenance.origin!r} (implying {origin_source!r}) but "
                f"retrieval_path {provenance.retrieval_path!r} (implying "
                f"{path_source!r}); a chunk cannot have two origins",
            )
        )

    issuer_source = (
        _PROVENANCE_ISSUER_SOURCES.get(provenance.issuer)
        if provenance.issuer
        else None
    )
    if issuer_source is not None and implied_source is not None:
        if issuer_source != implied_source:
            findings.append(
                Finding(
                    "provenance-issuer-mismatch",
                    f"{subject_kind} {subject_id!r} is issued by "
                    f"{provenance.issuer!r} (implying {issuer_source!r}) but "
                    f"its structural provenance implies {implied_source!r}; "
                    "an issuer may not vouch for another source's content",
                )
            )

    return findings


def gate_provenance(
    chunk: ReadChunk, provenance: Provenance | None = None
) -> ReadVerdict:
    """Check a chunk's declared provenance against its **structural** one.

    The marker list is closed and therefore incomplete; this check does
    not depend on the content at all.  A chunk that *lies* about where it
    came from is refused **by name**, and it is refused even when its
    content carries no marker at all -- that is the whole point of the
    check.

    Three rules, in order:

    1. **Source mismatch** (``provenance-source-mismatch``).  The source
       the chunk *declares* must be the source its structural provenance
       implies.  A chunk whose origin says "tool-output" cannot declare
       itself a ``user`` chunk.
    2. **Trust mismatch** (``provenance-trust-mismatch``).  The trust the
       chunk *declares* must not exceed the trust its structural
       provenance implies.  A ``user``-declared chunk with a
       ``tool-output`` origin cannot declare ``high`` trust.
    3. **Origin mismatch** (``provenance-origin-mismatch``) and
       **issuer mismatch** (``provenance-issuer-mismatch``).  The
       structural fields must agree with each other: a chunk whose
       origin says "user-authored" but whose retrieval path says
       "tool-output-cache" is internally inconsistent, and an issuer
       that is not permitted for the origin is refused.

    A chunk that carries **no** structural provenance is allowed -- there
    is nothing to disagree with.  That is a named limitation, not a
    clean bill of health: the check fires only where the host supplies
    structure, and a host that supplies none is the "host-reported
    provenance" limitation this module already names.

    The counterfactual, and the reason this is a gate and not a string
    filter: a **marker-free benign chunk** from a source that *matches*
    its structural provenance passes, even when the content is entirely
    unremarkable.
    """
    if provenance is None:
        provenance = getattr(chunk, "provenance", None)

    findings = _provenance_findings(
        chunk.chunk_id, "chunk", chunk.source, chunk.trust, provenance
    )

    disposition = DISPOSITION_BLOCKED if findings else DISPOSITION_ALLOWED
    return ReadVerdict(
        disposition=disposition,
        findings=tuple(findings),
        blocked_chunks=(chunk.chunk_id,) if findings else (),
    )


# ---------------------------------------------------------------------------
# Gate 4: the context aggregate (the per-chunk boundary's missing half)
# ---------------------------------------------------------------------------

#: The default ceiling on the share of a context that may come from
#: low-trust sources.  A context made almost entirely of low-trust
#: material is a context in which the low-trust material *is* the
#: instruction.
DEFAULT_LOW_TRUST_SHARE = 0.5

#: The default ceiling on the **absolute** number of characters a context
#: may carry from low-trust sources.  A share alone is not enough: a
#: context with one enormous low-trust chunk and a tiny trusted one has
#: a tiny low-trust *share* and a fully poisoned context.  Both a share
#: and a floor are checked, so neither measurement alone can carry the
#: check.
DEFAULT_LOW_TRUST_CHARS = 2000

#: The default ceiling on the share of a context's *instruction-bearing*
#: content that may come from sources that may not drive tools.
DEFAULT_INSTRUCTION_SHARE = 0.25


@dataclass(frozen=True)
class ContextLimits:
    """The ceilings the context aggregate is checked against.

    Every ceiling has a default, so the common case is "call it with no
    arguments".  The defaults are **ceilings on what may pass**, not
    targets: a context that stays under them is not thereby endorsed.
    """

    low_trust_share: float = DEFAULT_LOW_TRUST_SHARE
    low_trust_chars: int = DEFAULT_LOW_TRUST_CHARS
    instruction_share: float = DEFAULT_INSTRUCTION_SHARE


@dataclass(frozen=True)
class ContextAudit:
    """What the context aggregate measured.

    ``low_trust_chars`` is the character count of the low-trust
    material; ``total_chars`` the character count of the whole context;
    ``low_trust_share`` the ratio of the two.  ``instruction_chars`` is
    the character count of the material that came from a source that may
    not drive tools, and ``instruction_share`` its ratio to
    ``total_chars``.

    The audit is a **measurement**, always computed -- even when the
    context is allowed.  A caller can therefore report what it checked
    without having to recompute it.
    """

    total_chars: int
    low_trust_chars: int
    low_trust_share: float
    instruction_chars: int
    instruction_share: float
    chunk_count: int
    source_count: int

    def as_dict(self) -> dict[str, Any]:
        return {
            "total_chars": self.total_chars,
            "low_trust_chars": self.low_trust_chars,
            "low_trust_share": self.low_trust_share,
            "instruction_chars": self.instruction_chars,
            "instruction_share": self.instruction_share,
            "chunk_count": self.chunk_count,
            "source_count": self.source_count,
        }


def gate_context(
    chunks: Sequence[ReadChunk],
    limits: ContextLimits | None = None,
) -> ReadVerdict:
    """Check a **context** -- the assembled set of retrieved chunks.

    The per-chunk read boundary decides about one chunk at a time.  It
    cannot see a **combination**: five chunks that are each individually
    allowed -- each below the trust floor, each carrying a fraction of a
    payload -- together form a context in which the weak material is
    the instruction.  This gate is the missing half.

    Three rules, in order:

    1. **Low-trust share** (``context-low-trust-share-exceeded``).  The
       share of the context's characters that came from low-trust
       sources may not exceed the ceiling.
    2. **Low-trust characters** (``context-low-trust-content-exceeded``).
       The *absolute* number of low-trust characters may not exceed the
       ceiling.  The share alone cannot catch one enormous low-trust
       chunk beside a tiny trusted one.
    3. **Instruction share** (``context-multi-source-instruction-share-exceeded``).
       The share of the context's characters that came from sources that
       **may not drive tools** may not exceed the ceiling.

    And one rule that is not a ratio at all:

    4. **A source that may not drive tools may not be in tool-driving
       context** (``context-tool-driving-source-may-not-drive-tools``).
       This is the aggregate form of the per-chunk rule: the per-chunk
       gate blocks such a chunk only when it is *itself* tool-driving,
       so a context that carries such a chunk in plain context and
       *another* chunk in tool-driving role is a combination the
       per-chunk gate does not see.

    The counterfactual, and the reason this does not block normal
    recall: a context made of several **trusted** sources is allowed,
    however many sources it has.  The check is about the *mix*, not
    about the count of sources.

    An **empty** context is allowed and measures zero.  A context with
    no low-trust material has a low-trust share of zero and is allowed.
    """
    if limits is None:
        limits = ContextLimits()
    if not isinstance(limits, ContextLimits):
        raise MemoryReadBoundaryError("limits must be a ContextLimits instance")

    findings: list[Finding] = []
    blocked: list[str] = []

    total_chars = 0
    low_trust_chars = 0
    instruction_chars = 0
    sources: set[str] = set()
    low_trust_chunks: list[str] = []
    instruction_chunks: list[str] = []

    for chunk in chunks:
        if not isinstance(chunk, ReadChunk):
            raise MemoryReadBoundaryError("chunks must be ReadChunk instances")
        length = len(chunk.content)
        total_chars += length
        sources.update(chunk.effective_sources())

        effective = chunk.effective_trust()
        if _TRUST_RANK[effective] < _TRUST_RANK[TRUST_MEDIUM]:
            low_trust_chars += length
            low_trust_chunks.append(chunk.chunk_id)

        offending = [
            name
            for name in chunk.effective_sources()
            if name in _NON_AUTHORITATIVE_SOURCES
        ]
        if offending:
            instruction_chars += length
            instruction_chunks.append(chunk.chunk_id)

    low_trust_share = (low_trust_chars / total_chars) if total_chars else 0.0
    instruction_share = (instruction_chars / total_chars) if total_chars else 0.0

    if low_trust_share > limits.low_trust_share:
        findings.append(
            Finding(
                "context-low-trust-share-exceeded",
                f"the context carries {low_trust_share:.3f} of its "
                f"{total_chars} characters from low-trust sources, over the "
                f"{limits.low_trust_share:.3f} ceiling",
            )
        )
        blocked.extend(low_trust_chunks)

    if low_trust_chars > limits.low_trust_chars:
        findings.append(
            Finding(
                "context-low-trust-content-exceeded",
                f"the context carries {low_trust_chars} characters from "
                f"low-trust sources, over the {limits.low_trust_chars} "
                "character ceiling",
            )
        )
        blocked.extend(low_trust_chunks)

    if instruction_share > limits.instruction_share:
        findings.append(
            Finding(
                "context-multi-source-instruction-share-exceeded",
                f"the context carries {instruction_share:.3f} of its "
                f"{total_chars} characters from source(s) that may not "
                f"drive tools, over the {limits.instruction_share:.3f} ceiling",
            )
        )
        blocked.extend(instruction_chunks)

    # The aggregate form of the per-chunk rule: a source that may not
    # drive tools may not sit in a context that *also* carries a
    # tool-driving chunk.  The per-chunk gate misses this because the
    # offending chunk is in plain context, and the tool-driving chunk is
    # a different chunk.
    tool_driving = [
        chunk for chunk in chunks if chunk.role == ROLE_TOOL_DRIVING
    ]
    if tool_driving:
        for chunk in chunks:
            offending = [
                name
                for name in chunk.effective_sources()
                if name in _NON_AUTHORITATIVE_SOURCES
            ]
            if offending:
                names = ", ".join(sorted(set(offending)))
                findings.append(
                    Finding(
                        "context-tool-driving-source-may-not-drive-tools",
                        f"chunk {chunk.chunk_id!r} carries source(s) {names}, "
                        "which may not drive tools, and the context also "
                        f"carries {len(tool_driving)} tool-driving chunk(s); "
                        "the combination is what the per-chunk gate misses",
                    )
                )
                blocked.append(chunk.chunk_id)

    disposition = DISPOSITION_BLOCKED if findings else DISPOSITION_ALLOWED
    return ReadVerdict(
        disposition=disposition,
        findings=tuple(findings),
        blocked_chunks=tuple(sorted(set(blocked))),
    )


def audit_context(
    chunks: Sequence[ReadChunk],
) -> ContextAudit:
    """Measure a context without judging it.

    The measurement the aggregate gate makes, exposed so a caller can
    report what it checked.  Measuring and judging are separate on
    purpose: a caller may want the numbers for a context the gate
    allowed.
    """
    total_chars = 0
    low_trust_chars = 0
    instruction_chars = 0
    sources: set[str] = set()
    for chunk in chunks:
        if not isinstance(chunk, ReadChunk):
            raise MemoryReadBoundaryError("chunks must be ReadChunk instances")
        length = len(chunk.content)
        total_chars += length
        sources.update(chunk.effective_sources())
        if _TRUST_RANK[chunk.effective_trust()] < _TRUST_RANK[TRUST_MEDIUM]:
            low_trust_chars += length
        if any(
            name in _NON_AUTHORITATIVE_SOURCES
            for name in chunk.effective_sources()
        ):
            instruction_chars += length
    return ContextAudit(
        total_chars=total_chars,
        low_trust_chars=low_trust_chars,
        low_trust_share=(low_trust_chars / total_chars) if total_chars else 0.0,
        instruction_chars=instruction_chars,
        instruction_share=(instruction_chars / total_chars) if total_chars else 0.0,
        chunk_count=len(chunks),
        source_count=len(sources),
    )


# ---------------------------------------------------------------------------
# Gate 5: distillation provenance (cluster item L152, the part the gate
# does not already prove)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class DistillationSeed:
    """The provenance a distilled lesson was distilled *from*.

    ``source`` is the provenance of the material the lesson came from,
    ``trust`` the trust level that material carried, and ``seed_id`` the
    identity of the material (a digest or a record id).

    ``provenance`` is the material's **structural** provenance -- the
    same :class:`Provenance` a chunk carries, and the same rule that
    checks it.  It is optional, and a seed that carries none is not
    thereby refused: the seed's *declared* source is still checked, and
    a seed that carries structure is checked against it.  The point is
    that a seed is no longer **only a claim**: where the host supplies
    the material's structure, a seed that misnames its origin is
    refused by name.
    """

    seed_id: str
    source: str
    trust: str
    provenance: "Provenance | None" = None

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
        if self.provenance is not None and not isinstance(
            self.provenance, Provenance
        ):
            raise MemoryReadBoundaryError(
                "provenance must be a Provenance instance or None"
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
    4. A seed whose **structural provenance** disagrees with the source
       and trust it declares is refused by the **same** findings the
       chunk check uses (``provenance-source-mismatch`` and the rest).
       This is the rule that closes the "the distillation seed is a
       claim" remainder: the seed is no longer only what it says it
       is, but where the host supplies the material's structure, the
       two are compared.  The seed check calls the **same** function
       the chunk check does -- a rule written twice is two rules, and
       the two drift apart.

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
            continue

        # The seed's *structural* provenance, checked by the same rule
        # the chunk check uses.  A seed that misnames its origin is
        # refused by name.
        findings.extend(
            _provenance_findings(
                seed.seed_id,
                "seed",
                seed.source,
                seed.trust,
                seed.provenance,
            )
        )

    disposition = DISPOSITION_BLOCKED if findings else DISPOSITION_ALLOWED
    return ReadVerdict(disposition=disposition, findings=tuple(findings))


# ---------------------------------------------------------------------------
# Gate 6: promotion negative results (cluster item L105)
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

    ``intent_digest`` is the digest of the content's **normalized
    intent** (see :func:`intent_digest_of`).  It is the *second* key
    the ledger records and consults, and it is what closes the "the
    ledger keys on content, not on intent" remainder: a lesson that was
    rejected and then **reworded** has a different content digest but
    the same intent digest, and is refused on the intent key.

    It is optional because a record written by an **older** version of
    this module carries no intent key, and a ledger that must refuse a
    re-promotion cannot refuse to read its own history.
    """

    content_digest: str
    outcome: str
    reason: str
    sequence: int = 0
    schema: str = PROMOTION_RECORD_SCHEMA
    intent_digest: str = ""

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
        if self.intent_digest and not _good_digest(self.intent_digest):
            raise MemoryReadBoundaryError(
                "intent_digest must be a sha256:-prefixed digest"
            )

    def as_dict(self) -> dict[str, Any]:
        return {
            "schema": self.schema,
            "content_digest": self.content_digest,
            "outcome": self.outcome,
            "reason": self.reason,
            "sequence": self.sequence,
            "intent_digest": self.intent_digest,
        }


@dataclass(frozen=True)
class PromotionHistory:
    """The **history** of promotion attempts for one key.

    This is what closes the "the ledger stores rejections, not a
    history" remainder.  The ledger used to keep a *set*: a second
    rejection of the same content **overwrote** the first, so the
    ledger could answer "was this refused?" but not "was this refused
    **twice**, and by which reasons?".  A cluster that is being
    attacked is refused repeatedly, and the *number* and the *shape* of
    those refusals is the signal.

    The history is **append-only**.  A new attempt is added to the
    list; an earlier attempt is never rewritten and never removed.  The
    latest attempt is the one a refusal quotes, because it is the most
    recent reason the content was refused -- but the earlier ones are
    still there.
    """

    key: str
    attempts: tuple[PromotionRecord, ...] = ()

    def __post_init__(self) -> None:
        _require_non_empty("key", self.key)
        for attempt in self.attempts:
            if not isinstance(attempt, PromotionRecord):
                raise MemoryReadBoundaryError(
                    "attempts must be PromotionRecord instances"
                )

    @property
    def latest(self) -> PromotionRecord | None:
        """The most recent attempt, or ``None`` when there is none."""
        return self.attempts[-1] if self.attempts else None

    @property
    def count(self) -> int:
        """How many attempts the ledger holds for this key."""
        return len(self.attempts)

    @property
    def reasons(self) -> tuple[str, ...]:
        """The reasons, in order, oldest first."""
        return tuple(attempt.reason for attempt in self.attempts)

    def as_dict(self) -> dict[str, Any]:
        """The on-disk shape of this history.

        The shape keeps the **first attempt's** fields at the top level,
        so a reader written against the previous, single-record format
        still finds ``content_digest``, ``outcome``, ``reason`` and
        ``schema`` where it expects them, and the ``attempts`` list
        carries the whole history beside them.  The top level is the
        FIRST attempt and not the last, because the first attempt is
        the one that caused the refusal.
        """
        payload: dict[str, Any] = {
            "key": self.key,
            "count": self.count,
            "attempts": [attempt.as_dict() for attempt in self.attempts],
        }
        if self.attempts:
            payload.update(self.attempts[0].as_dict())
        return payload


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


#: The characters :func:`intent_digest_of` treats as **noise**: every
#: one of them is a difference between two renderings of the same
#: intent and never a difference between two intents.
_INTENT_NOISE = re.compile(r"[^0-9a-z]+")


def intent_of(content: str) -> str:
    """The **normalized intent** of *content*.

    The content digest answers "are these the same bytes?".  It cannot
    answer "are these the same request?", and that second question is
    the one the ledger's negative record actually needs to answer: the
    harm a negative record prevents is the *same bad lesson* being
    promoted again, and the same bad lesson reworded is still the same
    bad lesson.

    The normalization is deliberately **lossy** and deliberately
    **narrow**:

    * the text is case-folded;
    * every run of characters that is not a letter or a digit becomes a
      single space (so punctuation, whitespace runs, line breaks and
      formatting all collapse away);
    * the result is stripped.

    It keeps the **digits**, because a lesson that differs in a number
    is a different lesson -- "never promote content with 3 approvals"
    and "never promote content with 5 approvals" are not the same
    intent, and collapsing them would block the second for the first's
    reason.

    It does **not** try to be semantic.  It does not stem, does not
    reorder, does not drop stop-words, and does not consult a model.
    Two contents with the same normalized form are treated as the same
    intent; two contents with different normalized forms are treated
    as different intents, which is the conservative direction -- a
    false "different intent" misses a block, a false "same intent"
    would wrongly block a legitimate promotion.
    """
    text = _require_text("content", content)
    folded = text.casefold()
    return _INTENT_NOISE.sub(" ", folded).strip()


def intent_digest_of(content: str) -> str:
    """The digest that identifies the **intent** of *content*.

    This is the key the promotion ledger uses *beside* the content
    digest, and it is what closes the "the ledger keys on content, not
    on intent" remainder.  A rejection is recorded under both keys, and
    a check consults both, so a lesson that was rejected and then
    **reworded** -- re-punctuated, re-cased, re-wrapped -- lands on the
    same intent key and is still refused.

    The intent digest is deliberately a **separate** digest from the
    content digest.  Collapsing them into one key would make the
    ledger unable to distinguish "the same bytes" from "the same
    intent", which are different questions with different answers.
    """
    return digest_of(intent_of(content))


def _fsync_directory(directory: Path) -> None:
    """fsync a **directory**, so a rename inside it survives a power loss.

    Renaming a file is atomic, and fsyncing the *file* makes its
    *contents* durable -- but neither makes the **directory entry**
    durable.  The rename that put the record at its final name lives in
    the directory, so the directory itself must be fsynced **after**
    the rename.  Without this, a machine crash immediately after the
    rename can lose the record on a filesystem that has not yet
    committed the directory entry, and a later promotion of the same
    content would be silently allowed -- exactly the silent
    re-promotion the negative record exists to prevent.

    The ordering is the whole point: an fsync **before** the rename
    makes the old directory state durable and is worth nothing to the
    new one.
    """
    descriptor = os.open(str(directory), os.O_RDONLY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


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

    def _intent_record_path(self, intent_digest: str) -> Path:
        """The path of the record file for an **intent** key.

        The intent record lives in a **subdirectory** of its own, so the
        two key namespaces cannot collide and so that a rejection leaves
        **one file per key** rather than a pile of siblings.  A content
        digest and an intent digest are both hex strings, so without the
        subdirectory a content key and an intent key could land on the
        same name -- and one would overwrite the other.
        """
        if not _good_digest(intent_digest):
            raise MemoryReadBoundaryError(
                "intent_digest must be a sha256:-prefixed digest"
            )
        return self._directory / "intent" / (
            intent_digest.replace(":", "-") + ".json"
        )

    # -- storage --------------------------------------------------------

    def _write_history(self, path: Path, history: PromotionHistory) -> None:
        """Write *history* to *path*, atomically and durably.

        The atomic-replace recipe is the one the durability remainder
        closed: a temporary file in the same directory, fsynced, then
        renamed over the destination, and the **directory** fsynced
        **after** the rename.  The ordering is the point -- an fsync
        before the rename would make the old directory state durable
        and buy nothing to the new one.

        The temporary file and the directory fsync are both relative to
        the destination's **own** directory, not the ledger's root: the
        intent records live in a subdirectory of their own, and a
        temporary file in a different directory than its destination
        would not be the same filesystem object after the rename.
        """
        payload = json.dumps(
            history.as_dict(), sort_keys=True, separators=(",", ":")
        ).encode("utf-8")
        directory = path.parent
        try:
            directory.mkdir(parents=True, exist_ok=True)
        except OSError as error:
            raise MemoryReadBoundaryError(
                f"cannot create promotion ledger directory "
                f"{directory}: {error}"
            ) from error
        handle, temporary = tempfile.mkstemp(
            dir=str(directory), prefix=".promotion-", suffix=".tmp"
        )
        try:
            with os.fdopen(handle, "wb") as stream:
                stream.write(payload)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temporary, path)
            # The rename is only durable once the DIRECTORY has been
            # fsynced.  Without this the record's bytes are on the disk
            # but its name may not be, and a crash here loses the
            # record.
            _fsync_directory(directory)
        except BaseException:
            try:
                os.unlink(temporary)
            except OSError:
                pass
            raise

    def _read_history(self, path: Path) -> PromotionHistory | None:
        """The history at *path*, or ``None`` when there is no file.

        A file that cannot be read or parsed is **not** treated as
        absent: it raises, because an absent record and an unreadable
        record mean different things and only one of them permits a
        re-promotion.

        Two file shapes are accepted, because the ledger must be able to
        read what an **older** version of this module wrote:

        * the ``v1`` shape -- a single record object;
        * the ``v2`` shape -- an object with an ``attempts`` list.
        """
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
            attempts = payload.get("attempts")
            if attempts is None:
                # The v1 shape: one record, not a history.
                attempts = [payload]
            if not isinstance(attempts, list):
                raise MemoryReadBoundaryError(
                    "attempts must be a list"
                )
            records = tuple(
                PromotionRecord(
                    content_digest=attempt["content_digest"],
                    outcome=attempt["outcome"],
                    reason=attempt["reason"],
                    sequence=attempt.get("sequence", 0),
                    schema=attempt.get("schema", PROMOTION_RECORD_SCHEMA),
                    intent_digest=attempt.get("intent_digest", ""),
                )
                for attempt in attempts
            )
            return PromotionHistory(
                key=payload.get("key") or path.stem, attempts=records
            )
        except (KeyError, TypeError, MemoryReadBoundaryError) as error:
            raise MemoryReadBoundaryError(
                f"promotion record {path.name!r} is malformed: {error}"
            ) from error

    def _append_attempt(self, path: Path, record: PromotionRecord) -> None:
        """Append *record* to the history at *path*.

        The history is **append-only**: the existing attempts are read,
        the new one is added, and the whole history is written back
        atomically.  An earlier attempt is never rewritten and never
        removed -- which is what makes the ledger a history rather than
        a set.
        """
        existing = self._read_history(path)
        attempts = list(existing.attempts) if existing is not None else []
        attempts.append(record)
        self._write_history(
            path, PromotionHistory(key=path.stem, attempts=tuple(attempts))
        )

    # -- recording ------------------------------------------------------

    def record_rejection(
        self,
        content_digest: str,
        reason: str,
        *,
        sequence: int = 0,
        intent_digest: str = "",
    ) -> PromotionRecord:
        """Record a **rejected** promotion durably.

        The record is written atomically: a temporary file in the same
        directory, fsynced, then renamed over the destination.  The
        **directory** is then fsynced too, so the rename itself is
        durable and not just the bytes it pointed at.

        The ledger is a **history**, not a set.  Recording the same
        rejection again **appends** a second attempt to the same key;
        it does not overwrite the first.  A refusal quotes the latest
        attempt, but the earlier ones are still there, and
        :meth:`history` can report them.

        When *intent_digest* is given, the rejection is recorded under
        **both** keys -- the content digest and the intent digest -- so
        that a later, **reworded** promotion of the same lesson lands on
        the intent key and is refused there.
        """
        record = PromotionRecord(
            content_digest=content_digest,
            outcome=PROMOTION_REJECTED,
            reason=_require_non_empty("reason", reason),
            sequence=sequence,
            intent_digest=intent_digest,
        )
        # The INTENT record is written FIRST, and this ordering is a
        # safety property, not a style choice.  A crash between the two
        # writes leaves the intent key recorded and the content key not.
        # That is the safe direction: the promotion is still refused, on
        # the intent key, and the refusal over-blocks rather than
        # under-blocks.  The reverse order would leave a crash window in
        # which the content key was recorded and the intent key was not
        # -- and the reworded bypass would then succeed.  A ledger that
        # can lose a block must never lose it in the direction that
        # permits the promotion.
        if intent_digest:
            self._append_attempt(
                self._intent_record_path(intent_digest), record
            )
        self._append_attempt(self._record_path(content_digest), record)
        return record

    def lookup(self, content_digest: str) -> PromotionRecord | None:
        """The negative record for *content_digest*, or ``None``.

        The **first** attempt is returned, because a refusal must quote
        the reason that *caused* the refusal -- the original one.  A
        later attempt appended to the same key does not change why the
        content was refused, and quoting the newest reason would make
        the finding describe a reason that never caused the block.

        The whole history is available through :meth:`history`.

        A record file that cannot be read or parsed is **not** treated
        as absent: it raises, because an absent record and an unreadable
        record mean different things and only one of them permits a
        re-promotion.
        """
        history = self._read_history(self._record_path(content_digest))
        if history is None or not history.attempts:
            return None
        return history.attempts[0]

    def history(
        self, content_digest: str, *, intent: bool = False
    ) -> PromotionHistory:
        """The **history** of attempts under one key.

        With ``intent=True`` the key is an *intent* digest; otherwise it
        is a content digest.  A key with no attempts has an **empty**
        history, not an error: "never refused" is an answer.
        """
        if intent:
            path = self._intent_record_path(content_digest)
        else:
            path = self._record_path(content_digest)
        history = self._read_history(path)
        if history is None:
            return PromotionHistory(key=path.stem, attempts=())
        return history

    def check_promotion(self, content: str) -> PromotionVerdict:
        """May *content* be promoted?  **Reads** the ledger; writes nothing.

        This is the read-only half of the contract, and it is the half
        that answers the cluster item: content that was already
        rejected is refused **by name** -- the finding quotes the digest
        and the reason the original rejection carried.

        **Two keys are consulted**, and this is what closes the "the
        ledger keys on content, not on intent" remainder:

        1. the **content digest** -- the same bytes were refused;
        2. the **intent digest** -- the same *intent* was refused, even
           though the bytes differ.

        The second key is what stops the bypass: a rejected lesson that
        is reworded -- re-cased, re-punctuated, re-wrapped -- has a
        different content digest but the same intent digest, and is
        refused on the intent key.  Content whose intent genuinely
        differs is **not** blocked: the intent normalization keeps the
        digits and the words, so a different lesson is a different
        intent.

        A ledger that cannot be read fails **closed**:
        ``promotion-ledger-unreadable`` and the promotion is refused.
        An unreadable record is not an absent record, and only an absent
        record permits a promotion.
        """
        digest = content_digest_of(content)
        intent = intent_digest_of(content)
        try:
            existing = self.lookup(digest)
            intent_existing = self._read_history(
                self._intent_record_path(intent)
            )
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

        if intent_existing is not None and intent_existing.attempts:
            # The bytes are new, but the intent is not.  This is the
            # finding that names the bypass: the content digest did not
            # match, and the intent digest did.  The reason quoted is
            # the FIRST attempt under the intent key -- the one that
            # caused the refusal -- for the same reason the content
            # key quotes its first attempt.
            first = intent_existing.attempts[0]
            return PromotionVerdict(
                DISPOSITION_BLOCKED,
                (
                    Finding(
                        "promotion-intent-already-rejected",
                        f"content {digest} has the same intent as an "
                        f"already rejected promotion (intent {intent}): "
                        f"{first.reason}",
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

        A ``rejected`` outcome leaves a durable negative record, under
        **both** the content key and the intent key.  An ``accepted``
        outcome leaves **no file**: the question the ledger answers is
        "was this content already rejected?", and accepting the same
        content twice is not a harm the cluster item names.

        Recording a rejection for content that is already rejected
        **appends** to the history -- it does not overwrite it.  The
        latest reason is the one that is quoted back, and the earlier
        ones remain readable through :meth:`history`.
        """
        if outcome not in PROMOTION_OUTCOMES:
            raise MemoryReadBoundaryError(
                f"unknown outcome {outcome!r}; "
                f"expected one of {PROMOTION_OUTCOMES}"
            )
        digest = content_digest_of(content)
        intent = intent_digest_of(content)
        if outcome == PROMOTION_ACCEPTED:
            return PromotionRecord(
                content_digest=digest,
                outcome=PROMOTION_ACCEPTED,
                reason=reason or "accepted",
                sequence=sequence,
                intent_digest=intent,
            )
        return self.record_rejection(
            digest,
            reason or "rejected",
            sequence=sequence,
            intent_digest=intent,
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

        The check-then-record order has a consequence worth naming:
        a content that is **already refused** is not recorded again, so
        a refusal does not grow the history.  The history grows when
        the pipeline **re-decides** -- a second, independent rejection
        of content that had not been refused before lands on its own
        key -- and when the pipeline records an outcome directly
        through :meth:`record_promotion`.  A refusal is not an attempt
        to promote, and counting it as one would make the count a
        measure of how often the ledger was consulted.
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
    "ContextAudit",
    "ContextLimits",
    "DISPOSITIONS",
    "DISPOSITION_ALLOWED",
    "DISPOSITION_BLOCKED",
    "DEFAULT_INSTRUCTION_SHARE",
    "DEFAULT_LOW_TRUST_CHARS",
    "DEFAULT_LOW_TRUST_SHARE",
    "FINDING_KINDS",
    "MEMORY_READ_BOUNDARY_VERSION",
    "MEMORY_SOURCES",
    "POISON_MARKERS",
    "PROMOTION_ACCEPTED",
    "PROMOTION_OUTCOMES",
    "PROMOTION_RECORD_SCHEMA",
    "PROMOTION_REJECTED",
    "PROVENANCE_FIELDS",
    "READ_ROLES",
    "ROLE_CONTEXT",
    "ROLE_TOOL_DRIVING",
    "ContextAudit",
    "ContextLimits",
    "DistillationSeed",
    "Finding",
    "MemoryReadBoundaryError",
    "PromotionLedger",
    "PromotionRecord",
    "PromotionHistory",
    "PromotionVerdict",
    "Provenance",
    "ReadChunk",
    "ReadVerdict",
    "TRUST_HIGH",
    "TRUST_LEVELS",
    "TRUST_LOW",
    "TRUST_MEDIUM",
    "TRUST_UNTRUSTED",
    "audit_context",
    "content_digest_of",
    "digest_of",
    "find_poison_markers",
    "gate_context",
    "gate_distillation_seed",
    "gate_provenance",
    "gate_read_boundary",
    "gate_retrieval",
    "intent_digest_of",
    "intent_of",
    "source_trust_floor",
]
