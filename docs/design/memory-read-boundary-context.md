# The memory read boundary, per context and by structural provenance

Marker: **W12-P0POOL4-20261216-2050** · the two remainders the
previous memory slice named as unproven, closed **at the library level**.

Extended by **W12-P0POOL5-20261216-2324** · the next two remainders
from the same list, closed at the library level: **#6** (the
distillation seed is a claim) and **#7** (the ledger's durability is
bounded by the filesystem). The P0POOL5 slice's own section is at the
end of this document, under *P0POOL5: the seed and the durable
directory*.

Extended again by **W12-P0POOL6-20261217-0158** · the next two
remainders from the same list, closed at the library level: **#8**
(the ledger keys on content, not on intent) and **#9** (the ledger
stores rejections, not a history). The P0POOL6 slice's own section is
at the end of this document, under *P0POOL6: the ledger's intent key
and its history*.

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

---

# P0POOL5: the seed and the durable directory

Marker: **W12-P0POOL5-20261216-2324** · the next two named remainders
from the list above, closed **at the library level**.

## What was closed, and by what

| # | the remainder, as it was named | closed by |
|---|---|---|
| 6 | **The distillation seed is a claim.** `gate_provenance` checks a *chunk's* structural provenance; a distillation **seed** carries no structural fields at all, so a seed that misnames its origin passes unchecked. | **`DistillationSeed.provenance`** + the shared rule — the seed now carries the same `Provenance` a chunk carries, and is checked by the **same** function |
| 7 | **The promotion ledger's durability is bounded by the filesystem.** The atomic write makes the record's *bytes* durable, but the *rename* that gave the record its final name lives in the directory, and a directory entry that has not been fsynced can be lost by a power loss immediately after the rename. | **`_fsync_directory`** — the directory is fsynced **after** the rename |

## Gate 5: the seed's structural provenance

### The gap

`gate_distillation_seed` checked three things about a seed: that a
lesson names a seed at all, that the seed's source may not seed, and
that the seed's trust is above the floor. Every one of those is a
statement **about the seed's own declaration**. The seed said *"I came
from a `user` chunk, and I am `high` trust"* and the gate believed it,
because there was nothing else to compare that statement to. The
chunk check (`gate_provenance`) had a structural answer — the origin,
the retrieval path, the signer, the issuer — but a seed carried no
structural fields, so the answer was unavailable.

The consequence is the exact one the remainder named: a seed that
**misnames its origin** passes. A lesson distilled from a tool's output
can declare itself `user`-sourced and `high` trust, and the seed gate
has no ground on which to say no.

### The rule

`DistillationSeed` gains an optional `provenance` field — the same
`Provenance` a chunk carries. `gate_distillation_seed` then compares
the seed's declared source and trust against that structure, and
refuses it **by name** with the *same finding kinds* the chunk check
uses:

* `provenance-source-mismatch` — the seed declares a source its
  structure does not imply;
* `provenance-trust-mismatch` — the seed declares more trust than its
  structure allows;
* `provenance-origin-mismatch` — the seed's own origin and retrieval
  path name different sources;
* `provenance-issuer-mismatch` — the seed's issuer is not permitted to
  vouch for the source its structure implies.

### One rule, not two

The chunk check and the seed check **call the same function**:
`_provenance_findings(subject_id, subject_kind, source, trust,
provenance)`. This is deliberate. A rule written twice is two rules,
and the two drift apart — the drift is invisible until the day the two
disagree, and then the weaker one is the one that decides. The shared
function takes the subject's identity and kind as arguments, so the
finding says *which* subject failed (`seed 's-1' ...` vs `chunk 'c-1'
...`) while the rule that produced it is one piece of code.

A tooth pins this structurally: `test_the_seed_check_uses_the_same_rule_as_the_chunk_check`
compares the findings a chunk and a seed with the same mismatch
produce, and a second tooth counts the definitions of
`_provenance_findings` in the source and requires exactly **one**.

### What is *not* claimed

A seed that carries **no** structural provenance is still allowed. The
check fires only where the host supplies the structure — the same
host-reported limitation the chunk check already carries, and the same
one that keeps remainder **#2** open. The seed is no longer *only* a
claim; it is a claim **plus** a structure, where the host supplies
one, and the two are compared.

## Gate 6: the ledger's directory fsync

### The gap

`PromotionLedger.record_rejection` writes the record to a temporary
file in the ledger's directory, fsyncs the **file**, and renames it
over the destination. That is the standard atomic-replace recipe and
it does guarantee *old or new, never a mixture*. What it does **not**
guarantee is that the record's **name** survives a crash.

Renaming a file is atomic, and fsyncing the file makes its
**contents** durable. But the rename itself is a change to the
**directory**, and a directory entry that has not been fsynced can be
lost by a power loss immediately after the rename. The bytes are on
the disk; the name that points at them may not be. The record would
then be gone, and — this is the part that matters — the same content
could be **silently re-promoted**, which is exactly what the negative
record exists to prevent. The ledger's guarantee was therefore
bounded by the filesystem's willingness to commit a directory entry in
the right order, and nothing in the code said so.

### The rule

After `os.replace`, the directory is fsynced:

```python
os.replace(temporary, path)
# The rename is only durable once the DIRECTORY has been
# fsynced. ...
_fsync_directory(self._directory)
```

**The ordering is the point.** An fsync *before* the rename would make
the **old** directory state durable and would be worth nothing to the
new one — it would look like a durability measure and buy none. This
is the mistake the mutation table is built to catch: **M7** moves the
fsync to before the rename, and it is a one-line change that a
reviewer reading for "is there an fsync?" would wave through.

### What is *not* claimed

This is durability against a **crash of this machine**, not against a
host that loses the disk, a filesystem that ignores `fsync` on a
directory, or an operator who deletes the ledger. Remainder **#7** is
closed in the sense that the code no longer leaves the record's name
to chance; it is **not** closed in the sense that the ledger is now
unbreakable, and it was never claimed to be. The ledger remains
**host-reported** in the same way as the rest of the module.

## The teeth

**21 tests**, all behavioural: each exercises the shipped module and
reads the verdict it returns, or observes the real filesystem calls
the shipped module makes. None asserts on a string constant, and none
re-implements the rule it pins.

| class | tests | what it pins |
|---|---|---|
| `SeedStructuralProvenanceTests` | 10 | the four refusals on a seed, the marker-free benign seed, a seed with no structure still allowed, the chunk and seed checks producing the *same* findings, a malformed provenance refused at construction, and the seed's own rules keeping their order |
| `LedgerDirectoryDurabilityTests` | 7 | the record is written and the directory is fsynced, the fsync happens **after** the rename, the record survives a restart, the atomic write leaves no debris, and the *accepted* path fsyncs nothing |
| `SharedRuleTests` | 4 | exactly **one** `_provenance_findings` in the source, neither gate has a relaxed path, and `record_rejection` takes no `fsync`/`durable` flag that could switch the guarantee off |

### RED

The RED variant is the shipped module with **seven checks changed**:
the seed's structural check switched off, the four shared-rule checks
switched off, the directory fsync removed, and the directory fsync
moved **before** the rename.

**`Ran 21 tests, FAILED (failures=8)`** — 8 named failures,
**0 errors**.

### Every mutation is individually killed

The seven mutations were applied **one at a time** to the shipped
module and the teeth re-run against each. Every one produced at least
one named failure; **no mutation survived**:

| mutation | killed by |
|---|---|
| M1 the seed's structural-provenance check switched off | 6 failures |
| M2 the shared rule's source-mismatch check switched off | 2 failures |
| M3 the shared rule's trust-mismatch check switched off | 1 failure |
| M4 the shared rule's origin-mismatch check switched off | 1 failure |
| M5 the shared rule's issuer-mismatch check switched off | 1 failure |
| M6 the directory fsync removed | 2 failures |
| M7 the directory fsync moved **before** the rename | 1 failure |

The mutations were run **one at a time** deliberately. The previous
slice's M9 *survived* the first round, because the teeth had all been
written against the module with every mutation applied at once — and a
set of teeth that only ever saw the module broken in every way at the
same time does not prove each one independently. Running them singly
is the only way to learn that M7 in particular is caught by the
*ordering* tooth and not merely by the *presence* of an fsync.

### GREEN

**`Ran 21 tests, OK`** — 21/21.

The two previous slices' teeth are unchanged and still pass:

**`Ran 47 tests, OK`** and **`Ran 34 tests, OK`**.

All three together: **102/102 OK**.

## The counts

| | count | failures |
|---|---|---|
| component suite, baseline (fresh worktree at `8dd240dd`) | `Ran 21957 tests` | **4** |
| component suite, after, run 1 (fresh worktree at `7e07bee8`) | `Ran 21957 + 21 = 21978 tests` | **6** |
| component suite, after, run 2 (confirmation) | `Ran 21978 tests` | **4** (the baseline's set) |
| the new teeth alone | `Ran 21 tests` | **0** |
| the RED variant | `Ran 21 tests` | **8** |
| the previous slices' teeth (unchanged) | `Ran 47 + 34 = 81 tests` | **0** |
| all read-boundary teeth together | `Ran 102 tests` | **0** |
| repo gates, baseline (fresh worktree at `8dd240dd`) | `Ran 756 tests` | **13** |
| repo gates, after (fresh worktree at `7e07bee8`) | `Ran 756 tests` | **13** (the same 13) |
| bench, after (fresh worktree at `7e07bee8`) | `summary: 169/169 passed, 0 failed` | **0** |

The failure *membership* was diffed, not just the count. The failures
**common to every run** are the r8 referee-attribution tests
(`test_r8_commit_attribution`, `test_r8_tests_ran_ownership`), and they
name **other** slices' manifests — `agent-authorization-boundary`,
`bughunter-finding-gate`, `compaction-loss-bench`, `completion-proof`,
`constraint-survival-registry`, `memory-provenance-axis`,
`merged-tree-review`, `northstar-expand-search`, `state-transfer-audit`,
`refusal-hold-chain-close` — whose commits are **not** ancestors of
this branch (`git merge-base --is-ancestor`). `memory-read-boundary`
appears in **none** of the failure lists.

The three failures that moved between the two runs are **environment
artifacts, and each was measured at the pre-slice HEAD too**:

* `test_h_two_consecutive_runs_agree` (r6) compares two referee runs
  and differs only in a **wall-clock string**. At `8dd240dd` it gave
  **FAILED, OK, FAILED** across three isolated runs — a pre-existing
  flaky comparison of timing text.
* `test_process_backend_enforces_cpu_time_limit` measures a **CPU-time
  limit**. At `8dd240dd` it gave **FAILED, FAILED, OK, OK** across
  four isolated runs — pre-existing and load-sensitive.
* `test_bench_run_passes` failed in run 1 with **every** fixture
  reporting `OSError: [Errno 122] Disk quota exceeded`: the host's
  `/tmp` (`tmpfs`, 12G) was exhausted by concurrent wheel-build temp
  dirs. In isolation it is **OK**.

So the confirmation run's failure set **is** the baseline's set. The
**13** repo-gate failures are identical at both ends.

## What this slice changes in the remainder list

Closed by this slice:

* **#6 — the distillation seed is a claim.**  **CLOSED.** The seed
  carries a structural provenance and is checked by the chunk check's
  own rule. Still true of the *unstructured* case: a seed with no
  provenance is still only a claim.
* **#7 — the promotion ledger's durability is bounded by the
  filesystem.**  **CLOSED** for the crash-of-this-machine case: the
  directory is fsynced after the rename. Not closed against a host
  that loses the disk or a filesystem that ignores directory fsync.

Still open, with the same names: **#1** (not wired into the live
dispatch path), **#2** (the provenance is host-reported), **#5** (the
trust vocabulary is a ranking, not a lattice), **#8** (the ledger
keys on content, not on intent), **#9** (the ledger stores rejections,
not a history), **#10** (no live provider, model, network or runtime),
**#11** (the previous slice's `verified` flag is not re-checked here),
**#12** (the read boundary and the retrieval check are in-process
functions), **#13** (the context ceilings are defaults, not derived),
**#14** (the context aggregate counts characters, not influence),
**#15** (the structural vocabularies are closed), **#16** (`signer`
does not affect the trust).

### And what this slice adds as its own limits

17. **The seed's structure is host-supplied too.**  The seed is no
    longer *only* a claim, but a host that supplies no structure
    leaves the seed a claim. The seed check fires only where the
    host supplies the material's structure.
18. **The fsync is the platform's promise, not the code's.**  The code
    asks the kernel to make the directory entry durable; whether the
    kernel, the filesystem and the drive honour that is not the
    library's to prove, and on a filesystem that ignores directory
    fsync the guarantee is nominal.
19. **The ledger is still a set of refusals keyed by content.**  This
    slice makes each refusal durable; it does not make the ledger a
    history, and it does not change what a refusal is keyed on
    (remainders **#8** and **#9** are untouched).

## PARTIAL, again, and the reason is named

The two gates this slice adds are **shipped and proven as a library**.
They are **not** wired into the live dispatch path — `loop.py` is
shared surface and the card's constraints forbid touching it — so
nothing proves that a real distillation would carry a seed with a
structural provenance, or that a real rejection would be fsynced in a
real crash. The largest remaining gap is still remainder **#1**.

Per q5 **DO-NOT-ADMIT**, none of the nineteen limits above is
claimed, and q5's adjudication is unchanged (device-only, not
touched). No real external effect was produced by this slice.

---

# P0POOL6: the ledger's intent key and its history

Marker: **W12-P0POOL6-20261217-0158** · the next two remainders from
this document's own list, closed **at the library level**: **#8** (the
ledger keys on content, not on intent) and **#9** (the ledger stores
rejections, not a history).

Both were named at the start of the slice, before any code was
written:

> **#8 — the promotion ledger keys on content, not on intent.**  The
> negative record is keyed by the *content digest*.  So the same
> **intent** re-issued with different bytes (a reworded lesson, a
> re-ordered list, a reformatted prompt) gets a *different* digest and
> is **not blocked** — the ledger is bypassable by a trivial edit.
> That is exactly the "silent re-promotion" the whole ledger exists to
> prevent, and it is a real hole.
>
> **#9 — the ledger stores rejections, not a history.**  `record_rejection`
> **overwrites** the same digest's file with the new reason, and
> `record_promotion` for an *accepted* outcome writes **no file at all**.
> So the ledger cannot answer "was this content ever refused, and how
> many times, and by which reasons?" — a *set*, not a *history*.

Both are **library-level** and **disjoint** from the other five
windows: they touch `memory_read_boundary.py` and its own teeth file
and nothing else.

## Gate 7: the ledger's intent key

### The gap

The content digest answers "are these the same **bytes**?".  It cannot
answer "are these the same **request**?", and the second question is
the one the negative record actually needs to answer.  The harm a
negative record prevents is *the same bad lesson* being promoted again
— and the same bad lesson, reworded, is still the same bad lesson.

The bypass was one edit away.  A rejected lesson re-issued with a
different capitalisation, a trailing full stop, a tab instead of
spaces, or a re-wrap landed on a different content digest and was
**allowed**.  Every one of those is a difference between two
*renderings* of one intent and never a difference between two intents.

### The rule

`intent_of(content)` normalises, and `intent_digest_of(content)` is
the digest of the normalised text:

```python
_INTENT_NOISE = re.compile(r"[^0-9a-z]+")

def intent_of(content: str) -> str:
    text = _require_text("content", content)
    folded = text.casefold()
    return _INTENT_NOISE.sub(" ", folded).strip()
```

The normalisation is deliberately **lossy** and deliberately **narrow**:

* the text is **case-folded**;
* every run of characters that is not a letter or a digit becomes a
  **single space** — so punctuation, whitespace runs, line breaks and
  formatting all collapse away;
* the result is **stripped**;
* the **digits are kept**, because a lesson that differs in a number is
  a different lesson.  "never promote content with 3 approvals" and
  "never promote content with 5 approvals" are not the same intent,
  and collapsing them would block the second for the first's reason.

It does **not** try to be semantic: no stemming, no reordering, no
stop-word removal, no model.  Two contents with the same normalised
form are treated as the same intent; two contents with different
normalised forms are treated as **different** intents.  That is the
conservative direction — a false "different intent" misses a block, a
false "same intent" would wrongly block a legitimate promotion.

The ledger now records **and consults** both keys.  A rejection is
written under the content digest *and* under the intent digest; a
check consults the content key first and the intent key second, and
each refusal names **which key matched**, so the two failures are
distinguishable:

* `promotion-negative-record-exists` — the same **bytes** were refused;
* `promotion-intent-already-rejected` — the same **intent** was
  refused, although the bytes are new.

### The ordering is a safety property

The **intent** record is written **first**:

```python
if intent_digest:
    self._append_attempt(self._intent_record_path(intent_digest), record)
self._append_attempt(self._record_path(content_digest), record)
```

A crash between the two writes leaves the intent key recorded and the
content key not.  That is the safe direction: the promotion is still
refused, on the intent key, and the refusal **over-blocks** rather
than under-blocks.  The reverse order would leave a crash window in
which the content key was recorded and the intent key was not — and
the reworded bypass would then succeed.  A ledger that can lose a
block must never lose it in the direction that permits the promotion.

### The two keys live in two namespaces

The content record is a file named after the content digest; the
intent record is a file in an **`intent/` subdirectory** named after
the intent digest.  The distinction has to be the **directory**, not
the file name: when the content is *already* normalised, the two
digests are the **same digest**, and two files with the same name in
the same directory would overwrite each other.  The tooth measures
this directly.

### What is *not* claimed

The intent key is a **normalisation**, not a **semantic** match.  A
paraphrase that changes the words — "the poisoned lesson" → "never
learn this poisoned lesson" — has a different normalised form and is
**not** blocked.  Closing that would need a semantic key, and a
semantic key would false-block, which is the worse failure for a
promotion gate.  The honest claim is: a reworded lesson that differs
only in case, punctuation and whitespace is refused; a rephrased one
is not.

## Gate 8: the ledger's history

### The gap

`record_rejection` **overwrote** the same digest's file with the new
reason.  So the ledger could not answer "was this ever refused, how
many times, and by which reasons?" — and an *accepted* outcome wrote
no file at all, so it could not answer "was this ever **accepted**?"
either.  It was a set, not a history.

### The rule

The ledger now **appends**.  Every attempt under a key is kept, in
order, in a `PromotionHistory`:

```python
history = ledger.history(content_digest)          # count, reasons, attempts
history = ledger.history(intent_digest, intent=True)
```

* `history.count` — how many attempts the key carries;
* `history.reasons` — the reasons, in order;
* `history.latest` — the newest attempt;
* `history.attempts` — the whole ordered tuple.

A key with **no** attempts has an **empty** history, not an error:
"never refused" is an answer.

The on-disk shape keeps the **first** attempt's fields at the **top
level** (`content_digest`, `outcome`, `reason`, `schema`), so a reader
written against the previous single-record format still finds them
where it expects them, with the `attempts` list and the `count`
beside them.  A `v1` file — a single record object, no `attempts` list
— is still readable, because a ledger that must refuse a re-promotion
cannot refuse to read its own history.

### The refusal quotes the *first* reason

A refusal quotes the **first** attempt under the key — the one that
**caused** the refusal.  A later attempt appended to the same key does
not change why the content was refused, and quoting the newest reason
would make the finding describe a reason that never caused the block.
This preserves the contract the previous slices' teeth pinned
(`test_the_refusal_quotes_the_original_reason_not_the_new_one`), and
it is the reason the *content* key and the *intent* key both quote
their first attempt.

### A refusal does not grow the history

The check runs before the write, so a content that is **already**
refused is not recorded again.  This is worth naming, because it
sounds like the opposite of "the ledger is a history": the history
grows when the pipeline **re-decides** — a second, independent
rejection of content that had not been refused before lands on its own
key — and when the pipeline records an outcome directly through
`record_promotion`.  A refusal is not an attempt to promote, and
counting it as one would make the count a measure of how often the
ledger was **consulted** rather than how many times the pipeline
rejected something.  The tooth pins this, so the count cannot be
mistaken for what it is not.

## The teeth

**40 tests**, all behavioural: each exercises the shipped module and
reads the verdict it returns, or observes the real filesystem calls
the shipped module makes.  None asserts on a string constant, and none
re-implements the rule it pins.

| class | tests | what it pins |
|---|---|---|
| `IntentKeyTests` | 15 | the reworded lesson is refused, the re-cased and re-punctuated lesson is refused, the refusal names the intent and the original reason, the two failures are distinguishable by kind, a genuinely different lesson and a different digit count are still allowed, the intent record lives in its own namespace, the intent record is written **first**, the intent key survives a restart, and the intent key is computed from the content rather than supplied |
| `IntentNormalisationTests` | 7 | the case is folded, the punctuation becomes a single space, the words stay separate, the digits survive, the leading and trailing noise is removed, the word order is **not** changed, and the intent digest is the digest of the normalised text |
| `HistoryTests` | 12 | a second rejection appends rather than overwrites, the attempts are in order, the latest is the newest, the refusal quotes the **first** reason, the history survives a restart, an unseen key has an empty history, the intent key carries its own history, a `v1` file is still readable, the legacy top-level shape is kept, the write is still atomic, the check is still read-only, and a refusal does not grow the history |
| `NoRelaxedPathTests` | 6 | the intent check is not a parameter that can be turned off, the recording side cannot skip the intent key, the new finding kind is in the closed vocabulary, the new names are exported, the docstring names the two remainders, and the normalisation is **one** function |

### RED

The RED variant is the **pre-slice module** (`219c5b20`) with this
slice's teeth file dropped in.

**`Ran 40 tests, FAILED (failures=14, errors=19)`** — 33 named
failures, **0** unexpected passes.

### Every mutation is individually killed

**13 mutations**, applied **one at a time** to a **copy** of the
shipped module, with the teeth re-run against each.  Every one
produced at least one named failure; **no mutation survived**:

| mutation | killed by |
|---|---|
| M1 the intent does not case-fold | 6 failures |
| M2 the intent drops the digits | 2 failures |
| M3 the intent does not strip | 11 failures |
| M4 the check does not consult the intent key | 10 failures |
| M5 the rejection is not recorded under the intent key | 13 failures |
| M6 the content record is written **before** the intent record | 1 failure |
| M7 the history overwrites instead of appending | 5 failures |
| M8 the refusal quotes the latest reason | 1 failure |
| M9 the intent refusal quotes the latest reason | 1 failure |
| M10 the directory is fsynced **before** the rename | 1 failure |
| M11 the intent record shares the content namespace | 4 failures |
| M12 the intent digest is just the content digest | 13 failures |
| M13 the intent normalisation drops the spaces | 4 failures |

M9 and M13 **survived the first round**, and the reason is the same
one the previous slice learned: a tooth written against the module
with *every* mutation applied at once proves nothing about any single
one.  M9 (the intent refusal quoting the latest reason) and M13 (the
normalisation dropping the word separators) were killed only after
two teeth were added — the intent-key refusal quoting the **first**
reason, and the words staying separate.  Both are recorded here
because the survival is the evidence that the teeth needed those two
cases.

The mutations were run against a **copy**; the shipped source's md5
was identical before and after the whole run
(`e8dcca6d3af700174693c919f33098f7`).

### GREEN

**`Ran 40 tests, OK`** — 40/40.

The previous slices' teeth are unchanged and still pass: **`Ran 47
tests, OK`**, **`Ran 34 tests, OK`**, **`Ran 21 tests, OK`**.

All four together: **`Ran 142 tests, OK`**.

## The counts

| | count | failures |
|---|---|---|
| component suite, baseline (fresh worktree at `219c5b20`) | `Ran 22152 tests` | **4** |
| component suite, after (fresh worktree, this slice's changes only) | `Ran 22152 + 40 = 22192 tests` | **3** |
| the new teeth alone | `Ran 40 tests` | **0** |
| the RED variant (the pre-slice module) | `Ran 40 tests` | **14 failures + 19 errors** |
| the previous slices' teeth (unchanged) | `Ran 47 + 34 + 21 = 102 tests` | **0** |
| all read-boundary teeth together | `Ran 142 tests` | **0** |
| repo gates, baseline (fresh worktree at `219c5b20`) | `Ran 756 tests` | **13** |
| repo gates, after (fresh worktree at `8d9e2f62`) | `Ran 756 tests` | **13** (the same 13) |
| bench, after (fresh worktree at `8d9e2f62`) | `summary: 169/169 passed, 0 failed` | **0** |

The failure *membership* was diffed, not just the count.  The **13**
repo-gate failures are the **identical set** at both ends -- every one
of them is in `test_agent_text_rules`, `test_agent_text_measurements`
or `test_duplicate_definitions`, which are the **other windows'**
in-flight work (W1's evidence-grading slice adds
`tests/finding_evidence_grading.py` and
`tests/test_finding_evidence_grading.py`; the measurements and
duplicate-definition checks are theirs too).  None of them names this
slice's module or its teeth.

The component suite's failure set is the **baseline's set minus one**,
and the missing one is the known flaky:

* the baseline's four are three `test_r8_commit_attribution` /
  `test_r8_tests_ran_ownership` referee-attribution failures and
  `test_h_two_consecutive_runs_agree` (r6);
* the after run has the three r8 failures and **not** the r6 one.

`test_h_two_consecutive_runs_agree` compares two referee runs and
differs only in a **wall-clock string** (`0.000s` vs `0.005s`).  Re-run
in isolation against the after tree it gave **FAILED, OK, FAILED** over
three runs -- the same pre-existing flake the previous slice measured
at the pre-slice HEAD, and it is not this slice's.

## What this slice changes in the remainder list

Closed by this slice:

* **#8 — the promotion ledger keys on content, not on intent.**
  **CLOSED** for the rendering differences the normaliser names: a
  rejected lesson re-issued with different case, punctuation or
  whitespace is refused on the intent key.  **NOT** closed for a
  *rephrasing* — see the new limit **#20** below.
* **#9 — the ledger stores rejections, not a history.**  **CLOSED.**
  The ledger appends, every attempt under a key is kept in order, and
  `history()` reports the count, the reasons and the attempts.  A `v1`
  file written by the previous version is still readable.

Still open, with the same names: **#1** (not wired into the live
dispatch path), **#2** (the provenance is host-reported), **#5** (the
trust vocabulary is a ranking, not a lattice), **#10** (no live
provider, model, network or runtime), **#11** (the previous slice's
`verified` flag is not re-checked here), **#12** (the read boundary and
the retrieval check are in-process functions), **#13** (the context
ceilings are defaults, not derived), **#14** (the context aggregate
counts characters, not influence), **#15** (the structural
vocabularies are closed), **#16** (`signer` does not affect the
trust).

### And what this slice adds as its own limits

20. **The intent key is a normalisation, not a semantic match.**  A
    **rephrased** lesson — "the poisoned lesson" → "never learn this
    poisoned lesson" — has a different normalised form and is **not**
    blocked.  Closing that would need a semantic key, and a semantic
    key would false-block, which is the worse failure for a promotion
    gate.  The honest claim is narrower than "the same intent".
21. **A refusal does not grow the history.**  The check runs before the
    write, so a content that is already refused is not recorded
    again.  The count is therefore a count of *pipeline rejections*,
    not of *ledger consultations*, and the two must not be confused.
22. **The intent key inherits the ledger's host-reported trust.**  The
    ledger is written by the host that runs the promotion pipeline.  A
    host that simply never records a rejection bypasses the intent key
    exactly as it bypassed the content key — the intent key makes the
    *bypass harder*, not impossible.  The live-wiring gap is
    remainder **#1**.

## PARTIAL, again, and the reason is named

The two mechanisms this slice adds are **shipped and proven as a
library**.  They are **not** wired into the live dispatch path —
`loop.py` is shared surface and the card's constraints forbid touching
it — so nothing proves that a real promotion would be checked against
the intent key, or that a real rejection would be appended to the
history rather than overwritten.  The largest remaining gap is still
remainder **#1**.

Per q5 **DO-NOT-ADMIT**, none of the twenty-two limits above is
claimed, and q5's adjudication is unchanged (device-only, not
touched).  No real external effect was produced by this slice.
