# The memory read boundary, per context and by structural provenance

Marker: **W12-P0POOL4-20261216-2050** · the two remainders the
previous memory slice named as unproven, closed **at the library level**.

The previous slice (`W12-P0POOL3-20261216-1544`,
`docs/design/memory-read-boundary.md`) closed four cluster items as
libraries and named **twelve** things it had not proven. Two of them
are closed here:

| # | the remainder, as the previous slice named it | closed by |
|---|---|---|
| 3 | *The read boundary is per-chunk, not per-context.* The gate decides about one chunk at a time. It does not model a *context* — the assembled prompt — so a set of chunks that are each individually allowed is not itself checked for a combination effect. | **Gate 4, `gate_context`** — the context aggregate |
| 4 | *The poison-marker list is closed and therefore incomplete.* Ten phrases. A poisoned chunk that uses none of them is not *marked* by this list. | **Gate 3, `gate_provenance`** — structural provenance |

The other **ten** remainders are **still open** and are listed with the
same names at the end of this document.

---

## What was built

One module extended in place, one new teeth file. No new runtime
module, so the **installed surface does not move**: `1618` flat /
`1641` installed, unchanged, and **no ratchet was re-measured** — a
slice that adds no module has nothing to re-measure. (The previous
slice's five ratchets are therefore left exactly as they were; moving
them would be a false claim that the surface moved when it did not.)

| file | change |
|---|---|
| `components/northstar-agent-runtime/memory_read_boundary.py` | extended: `Provenance`, `ContextLimits`, `ContextAudit`, `gate_provenance`, `gate_context`, `audit_context`; `ReadChunk` gains a `provenance` field; 9 new finding kinds |
| `components/northstar-agent-runtime/tests/test_memory_read_boundary_context.py` | **new, 34 tests** |
| `docs/api/northstar-agent-runtime.md` | regenerated, +31 lines |
| `docs/design/memory-read-boundary-context.md` | this document |
| `research_notes/keyword-pool-p0-dispatch-2026-12-15.md` | row 14 |

The module still imports **no other runtime module**, and the previous
slice's `memory_tool_gate.py` is **untouched**.

---

## Gate 3: structural provenance

### The gap

The poison-marker list is **closed** — ten phrases — and a closed list
is by construction incomplete. The previous slice said so in its
docstring: a chunk carrying none of the ten is not *cleared*, only not
*marked*. So a poisoned chunk that phrases its payload differently
slips past the content check.

But the content check was never the only check. A chunk that is
*honest* about being a tool result is refused by the source check
already. The case the marker list misses is the one that matters: a
chunk that **lies** about where it came from — and a lie is exactly
what a marker list cannot see, because the liar chooses the words.

### The rule

`gate_provenance(chunk)` compares the chunk's **declared** provenance
against the **structural** provenance the chunk carries about itself:

| field | what it says |
|---|---|
| `origin` | what kind of thing produced the chunk |
| `retrieval_path` | how it reached the context |
| `signer` | who signed for it |
| `issuer` | what authority stands behind the signature |

Each structural field names a value from a **closed vocabulary**, and
each value maps to a memory source. The chunk's **implied source** is
the **lowest** of the sources its fields imply — a chunk whose origin
says "user-authored" and whose retrieval path says "tool-output-cache"
is a tool-output chunk, and the order of its own fields cannot change
that. A tooth pins this specifically, because the *first* claim is the
obvious wrong implementation and it survived the first round of teeth.

Four rules, in order, each refusing **by name**:

| finding | fires when |
|---|---|
| `provenance-source-mismatch` | the declared source is not the implied source |
| `provenance-trust-mismatch` | the declared trust exceeds the implied trust |
| `provenance-origin-mismatch` | the origin and the retrieval path imply different sources |
| `provenance-issuer-mismatch` | the issuer vouches for a source other than the one implied |

**The gate never reads the content.** A tooth pins that too: the same
structural provenance with a poison marker and with an innocent
sentence gives the same verdict. That is what makes it a *provenance*
check rather than a second string filter.

### The counterfactual

A **marker-free benign chunk** whose source matches its structural
provenance **passes** — content entirely unremarkable, provenance
entirely consistent. The teeth measure this, because a gate that
refused everything would mask every other tooth.

And the honest limitation: a chunk that carries **no** structural
provenance at all is **allowed**. There is nothing to disagree with.
The check fires only where the host supplies structure, which is the
same "host-reported provenance" limitation the previous slice already
named (remainder 2, still open) — this slice narrows it, it does not
close it.

---

## Gate 4: the context aggregate

### The gap

The read boundary decides about **one chunk at a time**. Five chunks
that are each individually allowed — each below the trust floor, each
carrying a fragment — together form a context in which the weak
material *is* the instruction. The per-chunk gate cannot see that,
because it never sees the set.

### The rule

`gate_context(chunks, limits=None)` measures the **assembled context**
and refuses **by name** when a ceiling is exceeded:

| finding | measures |
|---|---|
| `context-low-trust-share-exceeded` | the **share** of the context's characters from low-trust sources |
| `context-low-trust-content-exceeded` | the **absolute** character count from low-trust sources |
| `context-multi-source-instruction-share-exceeded` | the share from sources that **may not drive tools** |
| `context-tool-driving-source-may-not-drive-tools` | a forbidden source is in the context **and** the context also carries a tool-driving chunk |

The first three are **ratios and a floor**. The share alone is not
enough — a context with one enormous low-trust chunk beside a tiny
trusted one has a *small* low-trust share and a fully poisoned
context — so the absolute count is checked as well, and a tooth pins
that the two are separate checks with separate ceilings.

The fourth is not a ratio at all, and it is the **aggregate form of
the per-chunk rule**. The per-chunk gate blocks a forbidden source
only when that chunk is *itself* tool-driving. A context that carries a
forbidden-source chunk in **plain context** beside a **different**
tool-driving chunk is a combination the per-chunk gate does not see.
The tooth asserts that the per-chunk gate returns **allowed** for that
case first — otherwise the test would be measuring the per-chunk gate
and calling it the aggregate.

### The counterfactual

A context of several **trusted** sources is **allowed**, however many
it has. The check is about the **mix**, not about the number of
sources. A normal multi-source recall — a user's own note beside a
document — is not blocked, and a tooth measures it.

### The ceilings are defaults, not constants

`ContextLimits` carries the three ceilings with defaults
(`low_trust_share=0.5`, `low_trust_chars=2000`,
`instruction_share=0.25`). They are **ceilings on what may pass**,
not targets, and a context that stays under them is not thereby
endorsed. `audit_context(chunks)` exposes the measurement
separately from the judgement, so a caller can report what it checked
without recomputing it.

---

## The teeth

**34 tests**, all behavioural: each exercises the shipped module and
reads the verdict it returns. None asserts on a string constant, and
none re-implements the gate's rule — a tooth that re-implemented the
rule would pass against a broken gate.

| class | tests | what it pins |
|---|---|---|
| `ContextAggregateTests` | 12 | the four refusals, the trusted-mix counterfactual, the empty context, the audit's numbers, the blocked set, the per-chunk gate's blindness |
| `StructuralProvenanceTests` | 14 | the four refusals, the marker-free counterfactual, the empty provenance, the closed vocabularies, the content-independence, the lowest-claim-wins rule |
| `RemainderHonestyTests` | 8 | the exports, the closed finding vocabulary, the docstring, and that **neither gate has a relaxed path** |

### RED

The RED variant is the shipped module with **nine checks switched off**:
the four context checks, the four provenance checks, and the
lowest-claim rule (which returns the *first* structural claim instead
of the lowest).

**`Ran 34 tests, FAILED (failures=14)`** — 14 named failures,
**0 errors**.

### Every mutation is individually killed

The nine mutations were applied **one at a time** to the shipped module
and the teeth re-run against each. Every one produced at least one
named failure; **no mutation survived**:

| mutation | killed by |
|---|---|
| M1 low-trust-share check off | 1 failure |
| M2 low-trust-chars check off | 1 failure |
| M3 instruction-share check off | 1 failure |
| M4 tool-driving combination check off | 2 failures |
| M5 source-mismatch check off | 4 failures |
| M6 trust-mismatch check off | 4 failures |
| M7 origin-mismatch check off | 4 failures |
| M8 issuer-mismatch check off | 4 failures |
| M9 implied source takes the first claim, not the lowest | 2 failures |

**M9 survived the first round.** The teeth as first written did not
notice that the implied source was taken from the *first* structural
field rather than the *lowest*. Two teeth were added
(`test_the_lowest_structural_claim_wins_not_the_first_one` and
`test_the_lowest_structural_claim_wins_regardless_of_field_order`),
and M9 now dies. This is recorded because it is the useful half: the
mutation table would have said "9/9 killed" and been **wrong** if the
teeth had not been run one mutation at a time.

### GREEN

**`Ran 34 tests, OK`** — 34/34.

The previous slice's teeth are unchanged and still pass:

**`Ran 47 tests, OK`** — 47/47.

Both together: **81/81 OK**.

---

## The counts

| | count | failures |
|---|---|---|
| component suite, baseline (fresh worktree at `25668a9e`) | `Ran 21923 tests` | **3** |
| component suite, after (fresh worktree, only this slice's changes) | `Ran 21923 + 34 = 21957 tests` | **3** (the same 3) |
| the new teeth alone | `Ran 34 tests` | **0** |
| the naive RED variant | `Ran 34 tests` | **14** |
| the previous slice's teeth (unchanged) | `Ran 47 tests` | **0** |
| repo gates, baseline (fresh worktree at `25668a9e`) | `Ran 756 tests` | **13** |
| doc + packaging + publication gates, baseline | `Ran 47 tests` | **0** |
| doc + packaging + publication gates, after (clean worktree, only this slice's changes) | `Ran 47 tests` | **0** |

The **3** component-suite failures are the r8 referee-attribution tests
(`test_r8_commit_attribution`, `test_r8_tests_ran_ownership`). They
are about **other** slices' manifests and fail identically at the
pre-slice HEAD — the same three the previous slice recorded. The
**13** repo-gate failures are likewise identical at both ends.

### The working tree carries 7 packaging failures that are not this slice's

Run in the **working tree**, the doc + packaging + publication gates
report **7** failures, and none of them is this slice's:

* `test_every_component_declares_every_module_it_has` and
  `test_the_runtime_installed_surface_is_the_whole_surface` name
  `sandbox_enforcement_audit` and `sandbox_guard` — **another window's
  untracked modules**;
* `test_committed_api_pages_match_docstring_generation` and the two
  `component='northstar-agent-interop'` / `component='northstar-run-evidence'`
  freshness failures name **other windows'** API pages, which were
  regenerated by their own builds;
* `test_every_public_module_is_documented_or_deliberately_excluded`
  names the same two sandbox modules.

The same gates in a **clean worktree carrying only this slice's
changes** report **47 tests, 0 failures**; and they report **47 tests,
0 failures** at the **unmodified** baseline. So the 7 are the working
tree's, not the slice's. This is the same shape the previous slice
recorded, and it is named rather than hidden.

---

## What remains unproven

The previous slice named **twelve** remainders. **Two are closed here**
(3 and 4, above). The other **ten** are **still open**, with the same
names:

1. **Not wired into the live dispatch path.**  Still open. `loop.py` is
   shared surface and the card's constraints forbid touching it, so
   nothing proves a real tool call would pass through the read
   boundary, the context aggregate, or the provenance check. This is
   the single largest remaining gap.
2. **The provenance is host-reported.**  Still open, though narrowed.
   The *declared* source and trust are still the host's word. The
   structural provenance narrows the lie to one field — the host must
   now lie *consistently* across the declared source and the structural
   fields — but the host still supplies both sides of the comparison.
3. ~~The read boundary is per-chunk, not per-context.~~ **CLOSED** by
   `gate_context`.
4. ~~The poison-marker list is closed and therefore incomplete.~~
   **CLOSED** for the *lying-chunk* case by `gate_provenance`. **Still
   open** in the weaker sense that a chunk that tells the truth about
   being a tool result is caught by the source check, but a chunk that
   lies *consistently* — declaring `user` and carrying
   `user-authored` structure — is not caught by anything here.
5. **The trust vocabulary is a ranking, not a lattice.**  Still open.
   The structural check adds *more axes* (origin, path, signer,
   issuer) but they are all folded onto the same one-dimensional
   ranking, so the lattice is still a chain.
6. **The distillation seed is a claim.**  Still open. `gate_provenance`
   checks a *chunk's* structural provenance; a distillation **seed**
   carries no structural fields at all.
7. **The promotion ledger's durability is bounded by the filesystem.**
   Still open, untouched by this slice.
8. **The promotion ledger keys on content, not on intent.**  Still
   open, untouched.
9. **The ledger stores rejections, not a history.**  Still open,
   untouched.
10. **No live provider, model, network or runtime.**  Still open by
    design; the fixtures are offline.
11. **The previous slice's `verified` flag is not re-checked here.**
    Still open by design and still pinned by a tooth: the two checks
    are different facts.
12. **The read boundary and the retrieval check are in-process
    functions.**  Still open, and now **worse** in one respect and
    **better** in another: the context aggregate and the provenance
    check are in-process too, so a context assembled and checked in
    one process is not checked across a restart; but the aggregate
    check is the one that needed the whole set at once, so it is
    inherently in-process.

### And what this slice adds as its own limits

13. **The context ceilings are defaults, not derived.**  `0.5`, `2000`
    and `0.25` are chosen numbers. They are not fitted to a corpus and
    not derived from anything in the runtime; a context that stays
    under them is not thereby safe, and a context that exceeds them
    might be legitimate.
14. **The context aggregate counts characters, not influence.**  A
    chunk of 2000 characters that is entirely inert weighs the same as
    a chunk of 2000 characters that is entirely instruction.
15. **The structural vocabularies are closed.**  Six origins, six
    retrieval paths, two issuers. A chunk from a provenance the
    vocabulary does not name cannot declare one — the constructor
    refuses it — so it must declare **no** structural provenance, and
    then the check has nothing to say.
16. **`signer` does not affect the trust.**  A signature names *who*
    signed, not *what authority* stands behind it, so a self-signed
    chunk is trusted no further than its own origin. A signature
    scheme that would let a signer raise the trust is not modelled.

---

## PARTIAL, and the reason is named

The two gates are **shipped and proven as a library**, but **not wired
into the live dispatch path**. `loop.py` is shared surface and the
card's constraints forbid touching it, so nothing proves that a real
agent's assembled context would pass through `gate_context`, or that a
real chunk would carry the structural provenance `gate_provenance`
reads. That remainder is **not** closed by this slice, and the card
says so explicitly.

Per q5 **DO-NOT-ADMIT**, none of the sixteen limits above is claimed,
and q5's adjudication is unchanged (device-only, not touched).
