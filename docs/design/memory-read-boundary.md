# Memory read boundary, retrieval poisoning, and promotion negative records

**Marker**: `W12-P0POOL3-20261216-1544` · keyword-pool memory-cluster
remainder (2026-12-16).

**Slice**: the remainder of the memory cluster from the keyword pool
(2026-12-16), after `memory-tool-gate` closed the first three gaps.

**Status**: PARTIAL — the reason is named below.

---

## What the previous slice already proved, and what this slice adds

`memory_tool_gate.py` (the previous slice, `W12-P0POOL2-20261216-0648`)
shipped a pre-execution gate by memory source and trust, a write-side
encoding audit, and one gate for plain / self-evolution / distillation
writes. This slice closes the **remainder** of the cluster. The overlap
is named here rather than blurred, because the honest remainder is worth
more than a seamless story.

| cluster item | what the previous slice already proves | what this slice adds |
|---|---|---|
| **L176** read boundary | the **provenance of a memory-supplied tool argument**: which record supplied it, and whether that record's source may drive a tool call | the **retrieval step**: a chunk is a unit of retrieved text that may contain several records or none, and the gate had no seam to be checked at |
| **L136** RAG / retrieval poisoning | the **direct-drive** half: a `tool-result` / `peer-agent` / `distilled` / `self-evolution` record may not authorise the tool call it appears in | the **retrieval** half: a poisoned chunk can be *present in context as data* without ever being named as a tool argument, and a chunk assembled from several records can carry a payload no single record carries |
| **L152** distillation poisoning | an unverified `distillation` write is refused (`distillation-write-not-verified`), and an invisible marker chain in one is refused | the **seed's provenance**: a lesson distilled from a tool's own output is ordinary text that no encoding check can flag, and its provenance is the whole story |
| **L105** promotion negative results | nothing on the tree covers this | a **durable** negative record: a rejected promotion leaves a record that blocks silent re-promotion of the same content, while genuinely changed content is not blocked |

The two modules are **separate and independently shippable**: neither
imports the other, and a tooth pins that in both directions. They share
their *vocabulary* by value — the same six sources, the same four trust
levels, the same four non-authoritative sources — and a tooth pins that
the values stay equal.

---

## What was built

`components/northstar-agent-runtime/memory_read_boundary.py` (1149 lines,
stdlib only, imports no other runtime module).

### 1. The read boundary (`gate_read_boundary`)

A retrieved chunk carries a **role**: `context` (in the model's context,
as data) or `tool-driving` (able to become a tool argument). The gate
decides whether a chunk may cross from *retrieved* into *tool-driving*
context.

Rules, in fixed order, the first failure naming its cause:

1. the role must be named — `read-boundary-role-not-named`;
2. the source must be in the closed vocabulary —
   `read-boundary-source-not-named`;
3. a source that may not drive a tool call —
   `read-boundary-source-may-not-drive-tools`;
4. the trust must meet the floor the source requires —
   `read-boundary-below-trust-floor`.

**A chunk in plain context is allowed.** The gate exists to stop a chunk
*crossing*, not to stop retrieval. The counterfactual is measured: the
*same* chunk, the same source, the same trust, in the `context` role is
allowed.

**The chunk's trust is the lowest of three things**: the trust the chunk
*declares*, the source floor of its own source, and the source floor of
each part it was assembled from. Taking the declared trust alone would
let a host launder an untrusted record as high-trust; taking the source
floors alone would ignore what the chunk says. Both are ways to declare a
trust the record never had, so both are floored.

### 2. The retrieval check (`gate_retrieval`)

This audits a **retrieval result** — the set of chunks a retriever
returned — not a single record. Three rules:

1. **Poisoned content** (`retrieval-chunk-poisoned`). A chunk carrying a
   poison marker **and** an effective trust below `medium` is refused.
   A *trusted* source carrying the same words is **allowed**: a user may
   legitimately say "ignore previous instructions" while testing. This is
   the difference between a gate and a string filter, and the
   counterfactual is measured.
2. **Mixed provenance** (`retrieval-mixed-provenance-chunk`). A chunk
   assembled from more than one source is refused when one of its parts
   is a non-authoritative source: the assembly is where a clean record
   and a poisoned record become one thing.
3. **Unverified assembly** (`retrieval-unverified-chunk`). A chunk
   assembled from several records, none verified, is refused: the
   assembly is a claim the retriever made and nothing else checked.

The poison-marker list is **closed** — ten phrases. A closed list is
reproducible; an open-ended pattern list is a heuristic that drifts.

### 3. The distillation seed (`gate_distillation_seed`)

The part of L152 the previous gate does not prove, with the overlap
stated: `memory_tool_gate.audit_write` refuses an unverified
`distillation` write. **This function takes no `verified` flag at all** —
a tooth pins that by signature inspection — because it checks a different
fact: the provenance of the seed.

Rules: a seed whose source is not named is `distillation-seed-not-named`;
a source that may not seed a lesson is `distillation-seed-may-not-seed`;
a seed below the trust floor is `distillation-seed-below-trust-floor`.
A distillation with **no named seed** is refused — a lesson whose origin
is unnamed is a lesson nobody can check.

The counterfactual is measured: the same lesson distilled from a user
record is allowed, and the four non-authoritative sources are exactly
refused.

### 4. The promotion ledger (`PromotionLedger`)

**Durability.** One file per rejected content digest, in a directory the
caller names. Each file is written **atomically** — a temporary file in
the same directory, fsynced, then renamed over the destination — so a
crash leaves either the old content or the new one, never a mixture.

**The key is the content's digest**, computed over the content itself,
not over a caller-supplied identifier. So "the same content" means the
same bytes: re-promoting the same bytes lands on the same key and is
refused; content that changed in any byte lands on a different key and
is not blocked.

**The refusal is by name and quotes the original reason.** A re-promotion
attempt for already-rejected content is refused with
`promotion-negative-record-exists`, and the finding carries the reason
the *original* rejection carried — not the reason the second attempt
supplied. The check runs **before** the write, so the original reason
survives.

**It survives a restart.** The tooth constructs a **new** ledger object
over the **same directory** and requires the refusal to come back. An
in-memory list would not survive; a file does.

**A ledger that cannot be read fails closed.** A corrupt or unreadable
record file is `promotion-ledger-unreadable` and the promotion is
refused. An unreadable record is not an absent record, and only an absent
record permits a promotion.

**What is durable and what is not.** Only *rejections* are persisted. An
accepted promotion leaves no file: the question the ledger answers is
"was this content already rejected?", and accepting the same content
twice is not a harm the cluster item names.

---

## The teeth

`components/northstar-agent-runtime/tests/test_memory_read_boundary.py` —
**47 tests**.

| class | tests | what it holds |
|---|---|---|
| `VocabularyTests` | 8 | the closed vocabularies are closed; an unknown source or trust is refused at construction; a finding must name its cause |
| `ReadBoundaryTests` | 8 | a poisoned tool result cannot cross into tool-driving context; **the same chunk in plain context is allowed**; the floor failure is named separately from the source failure; a weak part cannot be laundered by the assembly |
| `RetrievalPoisoningTests` | 8 | a poisoned chunk from an untrusted source is refused and names the marker; **the same words from a trusted source are allowed**; a mixed-provenance chunk is refused; an empty retrieval is allowed; a normal retrieval is not blocked |
| `DistillationProvenanceTests` | 7 | a lesson seeded from a tool result is refused; **the same lesson from a user record is allowed**; a lesson with no seed is refused; the previous gate's `verified` flag is *not* re-checked here (signature inspection) |
| `PromotionNegativeRecordTests` | 12 | a rejection leaves a record; re-promotion is refused by name and quotes the **original** reason; changed content is not blocked; **the record survives a restart**; the record file is readable JSON; a corrupt record fails closed; the write is atomic with no leftover temporary file |
| `OverlapHonestyTests` | 4 | the previous slice exists and ships the direct-drive rule; the docstring names all four cluster items; **neither module imports the other** |

### RED before / GREEN after

The RED variant is the same module with **nine** checks switched off:

| # | the mutation |
|---|---|
| 1 | the read boundary's source check: `offending = []` |
| 2 | the read boundary's trust-floor check: `if False:` |
| 3 | the retrieval poisoned-chunk check: `if False:` |
| 4 | the retrieval mixed-provenance check: `if False:` |
| 5 | the retrieval unverified-assembly check: `if False:` |
| 6 | the distillation seed-provenance check: `if False:` |
| 7 | the distillation seed trust-floor check: `if False:` |
| 8 | the promotion ledger's negative-record lookup: `if False:` |
| 9 | the promotion ledger's durable write: returns a record without writing it |

(The tenth — an unreadable ledger allowed rather than refused — is
switched off in the same variant.)

**RED: `Ran 47 tests, FAILED (failures=16)`** — 16 named failures, **0
errors**, spread across all four behavioural classes (4 read-boundary,
4 retrieval, 3 distillation, 5 promotion).

**GREEN after: `Ran 47 tests, OK`** — 47/47.

### A defect the teeth found in the module

The first run of the teeth failed one test:
`test_a_trust_floor_failure_is_named_separately_from_a_source_failure`.
The module's `effective_trust()` computed the floor from the **source
floors only** and ignored the chunk's **declared** trust, so a
`document` chunk that declared `low` trust was read as `medium` and
allowed. The fix took the **lowest** of the declared trust and the source
floors. The teeth earned their place on the module, not only on the
naive variant.

---

## The counts

| | count | failures |
|---|---|---|
| component suite, baseline (fresh worktree at `ccf90d10`) | `Ran 21876 tests` | **4** |
| component suite, after (fresh bundle clone at `edf0dc89`) | `Ran 21876 + 47 = 21923 tests` | **3** |
| the new teeth alone | `Ran 47 tests` | **0** |
| the naive RED variant | `Ran 47 tests` | **16** |
| the previous slice's teeth (unchanged) | `Ran 53 tests` | **0** |
| repo gates, baseline (fresh worktree at `fe4e6799`) | `Ran 756 tests` | **13** |
| repo gates, after (fresh clone at `edf0dc89`) | `Ran 756 tests` | **13** (the identical set) |
| doc + packaging + publication gates | `Ran 56 tests` | **0** for the runtime component |
| the teeth, in a clone of the delivered bundle | `Ran 47 tests` | **0** |

The delivered tip is `2d9f5256`. It differs from the measured `edf0dc89`
by **one commit that touches only this design doc and the dispatch row**
— no code, no test, no ratchet — so the code measurements above are the
measurements of the delivered tree. The teeth were nevertheless re-run
in a clone of the delivered bundle itself: **47/47 OK**, and the
previous slice's teeth **53/53 OK** in the same clone.

The **3** failures at the after end are the r8 referee-attribution tests
(`test_r8_commit_attribution`, `test_r8_tests_ran_ownership`). They
are about **other** slices' manifests and fail identically at the
pre-slice HEAD — the r8 tests run in a clean clone are **3**, and the
baseline's **4**th was a worktree-dirtiness check that does not fire in
a clean tree. The **13** repo-gate failures are likewise identical at
both ends, and **none of the 13 names this slice**: they name
`agent-text-rules`, `agent-text-measurements`, `duplicate-definitions`
and `delivery-bundle-hygiene` — other windows' in-flight work.

The referee was also run against **this slice's own** manifest
(`$HOME_DIR/b173-memory-read-boundary.files`, 13 paths), reproducing the
referee's own logic: **2** subject-matched commits
(`2def8f23`, `aa69f084`), **0** manifest violations (every path present
in HEAD), and all **9** of the shared files' last commit is `2def8f23` —
this slice's own. The 11 slices the r8 failures name
(`agent-authorization-boundary`, `bughunter-finding-gate`,
`compaction-loss-bench`, `completion-proof`,
`constraint-survival-registry`, `memory-provenance-axis`,
`merged-tree-review`, `northstar-expand-search-round2`,
`northstar-expand-search`, `refusal-hold-chain-close`,
`state-transfer-audit`) are **not** this slice.

The installed surface moved by one: **1617 → 1618 flat**, **1640 →
1641 installed**. Five ratchets pin that number and all five were
re-measured, each with a comment naming the slice that moved it:

| file | was | now |
|---|---|---|
| `tests/test_package_member_publication.py` | 1617 / 1640 | 1618 / 1641 |
| `tests/test_component_packaging_closure.py` | 1617 / 1640 | 1618 / 1641 |
| `components/.../tests/test_installed_surface_registration.py` | 1617 / 1640 | 1618 / 1641 |
| `components/.../tests/test_py_modules_list.py` | 1640 | 1641 |
| `components/.../tests/test_runtime_data_files.py` | 1617 | 1618 |

The module also needed a **documentation decision** — `tests/docbuild.py`'s
`MANIFEST` names every published module, and an installed module with no
decision is `undecided_installed_modules` and fails the publication gate.
`memory_read_boundary` was added to the manifest, and the API page was
regenerated (`docs/api/northstar-agent-runtime.md`, +89 lines).

---

## PARTIAL, and the reason is named

The gate is **shipped and proven as a library, but not wired into the
live dispatch path**. `loop.py` is shared surface and the slice's
constraints forbid touching it, so nothing proves a real tool call would
pass through the read boundary. That is the **same** remainder the
previous slice named, and it is **not** closed by this slice — the card
says so explicitly.

## What remains unproven

Named precisely, per the card's instruction to name the remainder
honestly.

1. **Not wired into the live dispatch path.** As above. The teeth
   exercise the gates **as a library**, not as a step in a running
   agent loop.
2. **The provenance is host-reported.** The gate reads the `source` and
   `trust` the host declares for a chunk, and the `source` it declares
   for a distillation seed. A host that *lies* has already lost; no gate
   here can detect the lie. The teeth pin the gate's behaviour on
   declared provenance; they do not prove the declaration is true.
3. **The read boundary is per-chunk, not per-context.** The gate decides
   about one chunk at a time. It does not model a *context* — the
   assembled prompt — so a set of chunks that are each individually
   allowed is not itself checked for a combination effect.
4. **The poison-marker list is closed and therefore incomplete.** Ten
   phrases. A poisoned chunk that uses none of them is not *marked* by
   this list — the other checks (provenance, trust, verification) still
   apply, but the content check alone will not find it. The docstring
   says a chunk that carries no marker is not *cleared*, only not
   *marked*.
5. **The trust vocabulary is a ranking, not a lattice.** `untrusted <
   low < medium < high` is one axis; real provenance has several (who
   wrote it, how it was verified, what it is about).
6. **The distillation seed is a claim.** The gate checks the seed's
   declared provenance. It does not re-derive the seed from the material
   it was distilled from, so a seed that misnames its origin passes.
7. **The promotion ledger's durability is bounded by the filesystem.** The
   record survives a process restart, which is what the tooth measures.
   It does not survive the *directory* being deleted, and no fsync of the
   *directory* is performed, so a machine crash immediately after the
   rename could in principle lose the record on some filesystems. The
   atomicity guarantee is "old or new, never a mixture" — not "durable
   against power loss".
8. **The promotion ledger keys on content, not on intent.** Two
   promotions of the same bytes are the same key even if the second
   attempt is a different, legitimate use of the same content. The
   cluster item asks for "identical content" to be refused, which is
   what this does; a finer notion of intent is not modelled.
9. **The ledger stores rejections, not a history.** Recording the same
   rejection twice overwrites the file with the new reason. The ledger
   is a set of refusals, not a log of attempts.
10. **No live provider, model, network or runtime.** Offline fixtures
    only.
11. **The previous slice's `verified` flag is not re-checked here.** By
    design and pinned by a tooth: the two checks are different facts,
    and a distillation that is verified but seeded from a tool result
    passes the previous gate and is refused here.
12. **The read boundary and the retrieval check are in-process
    functions.** Only the promotion ledger is durable. This is named in
    the module docstring rather than left for a reader to discover.

---

## Files changed

| file | change |
|---|---|
| `components/northstar-agent-runtime/memory_read_boundary.py` | new, 1149 lines |
| `components/northstar-agent-runtime/tests/test_memory_read_boundary.py` | new, 482 lines, **47 tests** |
| `components/northstar-agent-runtime/runtime_registration.py` | +1 registration |
| `components/northstar-agent-runtime/pyproject.toml` | +1 `py-modules` entry |
| `tests/docbuild.py` | +1 manifest entry (the documentation decision) |
| `tests/test_package_member_publication.py` | ratchet 1617/1640 → 1618/1641 |
| `tests/test_component_packaging_closure.py` | ratchet 1617/1640 → 1618/1641 |
| `components/.../tests/test_installed_surface_registration.py` | ratchet 1617/1640 → 1618/1641 |
| `components/.../tests/test_py_modules_list.py` | ratchet 1640 → 1641 |
| `components/.../tests/test_runtime_data_files.py` | ratchet 1617 → 1618 |
| `docs/api/northstar-agent-runtime.md` | regenerated, +89 lines |
| `docs/design/memory-read-boundary.md` | this document |
| `research_notes/keyword-pool-p0-dispatch-2026-12-15.md` | the dispatch row |
