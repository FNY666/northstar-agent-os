# Durable consumption and an injected clock for the proposal-to-commit witness

Marker: W12-NEXT-20261216-0154 · keyword-pool P0-1 slice 2 (2026-12-16)
· follows `docs/design/proposal-witness.md` (W12-P0POOL-20261215-2045)
· aligns with advisor q5 G3 FAIL.

## The slice

The prior slice built the proposal-to-commit witness and named two gaps
in its own "What remains unproven". This slice closes both.

* **(a) A durable consumed-witness ledger.** The prior `WitnessLedger`
  kept the consumed set in memory, so a process restart lost it and a
  replay after the restart succeeded. `DurableWitnessLedger` is a
  file-backed, append-only, hash-chained log: the consumption survives
  the restart, a replay after it is refused, and a torn last record is
  handled **by name** rather than silently forgiven.
* **(b) Witness expiry against an injected clock.** Every instant was a
  caller-supplied integer, so a caller that passed the wrong `now`
  controlled the verdict, and a clock that moved backwards was silently
  accepted as an older moment. `WitnessClock` is an injected,
  monotonic source of instants; an instant that moves it backwards is
  refused **by name** (`clock moved backwards`), and the validity window
  is bound into the witness at qualification.

The sink-raises semantics stay explicit: an effect-then-raise leaves the
witness consumed, is reported as such, and is never retried.

## What was built

Two files, both in the runtime component:

| File | Change |
|---|---|
| `components/northstar-agent-runtime/proposal_witness.py` | EXTENDED — the clock, the durable ledger, the two new refusal reasons, the clock wiring |
| `components/northstar-agent-runtime/tests/test_witness_durability.py` | NEW — 36 teeth |

No new module: the durable ledger and the clock belong to the witness's
own semantics, so extending `proposal_witness.py` keeps the installed
surface exactly as it was and keeps the change inside one file.

### The durable ledger

`DurableWitnessLedger(path)` is an append-only JSON-lines log with a
sidecar lock (`<path>.lock`), a gapless one-based sequence, and a hash
chain.

| Element | What it is |
|---|---|
| `LedgerRecord` | One record: `seq`, `kind` (`issue` / `consume` / `tail-repaired`), `witness_id`, `instant`, `number`, `body`, `prev_hash`, `record_hash` |
| `DurableWitnessLedger.issue()` | Writes the **whole witness** as the record's body, so the witness survives the restart |
| `DurableWitnessLedger.consume()` | Writes the consumption **before** returning `True` |
| `DurableWitnessLedger.repaired()` | The witness ids a torn tail claimed, one per repair |
| `DurableWitnessLedger.chain_head` | The hash of the last record |

Three design decisions that were not obvious.

#### The witness body is on disk, not just its id

An issue record carries the whole witness. Without that, a replay after
the restart would be refused as *"no such witness"* — a refusal that is
technically true and practically useless: the caller cannot tell "you
never had this witness" from "you already used it". With the body on
disk, the replay is refused as `witness already consumed`, which is the
truth. `test_the_witness_body_survives_the_restart_so_the_refusal_names_the_cause`
pins it.

#### A torn tail is named, not forgiven

The last record may be a half-written line: a writer can die mid-append.
The prior slice's in-memory ledger had no such state, and a naive file
ledger would drop the fragment silently — telling the consumer "nothing
happened" when in fact a consumption may have been lost.

This ledger truncates the fragment and writes a `tail-repaired` record
that **names** the witness the fragment claimed. The repair is itself in
the chain, so it chains to the last intact record rather than to the
genesis. A fragment that names no witness is still named — by the empty
id — so the loss is never silent.

The truncation matters, and it was a bug the teeth caught: without it,
the repair landed on the same line as the fragment and the line became
unreadable, destroying the record the repair was meant to preserve. The
first run of the teeth failed with `IndexError` on
`test_the_repair_is_itself_in_the_chain`; that is what found it.

#### The clock is part of the record

Every record carries the instant it was written. The instants never
decrease down the log, and a record whose instant moves backwards is
refused rather than reordered: a log whose ordering cannot be trusted
cannot say which came first.

### The injected clock

`WitnessClock` holds the **highest** instant it has ever reported.

| Method | What it does |
|---|---|
| `read()` | The current instant |
| `observe(instant)` | Accept an instant; refuse one older than the highest seen |
| `set(instant)` | Move the clock; refuse to move it backwards |
| `advance(seconds)` | Move forward; never backwards |
| `highest` | The high-water mark |

`ClockMovedBackwards` is the exception, and `REASON_CLOCK_BACKWARDS`
(`"clock moved backwards"`) is the refusal reason at the module's
boundary.

**The clock is checked before the consumption.** A backwards clock is a
fault in the *measurement*, not a commit attempt, so the witness is left
alive: the refusal happens before the consume, and the sink is not
called. A refusal that says "the state changed" cannot be acted on —
the repair for a backwards clock is a different one, so it gets a
different name.

**The refusal is not the "not yet valid" refusal.** With no clock
injected, a commit at an earlier instant is refused as `grant is not yet
valid` — a *policy* reason a caller can act on by qualifying again. The
backwards clock is a different fault and says so.
`test_a_clock_that_moves_backwards_is_not_the_same_as_a_not_yet_valid_commit`
pins the difference, and
`test_the_backwards_refusal_is_its_own_reason_not_a_state_change` pins
that it is not one of the neighbouring reasons either.

### The validity window is bound into the witness

The witness already carried `valid_from`, `valid_until`, `issued_at` and
`expires_at`; this slice makes the *binding* explicit and tests it. The
witness's window is the window the grant was in force **when the witness
was issued**, and the commit is checked against the window the witness
carries — not against one recomputed from the grant at commit time. The
`ttl_seconds` window (`expires_at`) and the grant's window are two
different windows, and the witness's own expiry is checked against the
injected clock.

`qualify()` and `TrustedSink.commit()` now take `now: int | None`. With
a clock injected, `now` may be `None` and the clock's reading is the
instant. Without a clock, `now` must be an int, as before — so the
prior slice's 52 teeth pass unchanged.

### The refusal vocabulary

Two reasons were added to the closed set:

| Reason | Meaning |
|---|---|
| `clock moved backwards` | The instant offered is older than one already recorded |
| `witness ledger tail was torn` | Reserved for the torn-tail repair; the repair itself is reported through `repaired()` |

The vocabulary stays closed and is still 19 reasons. `REASON_TORN_TAIL`
is reserved rather than produced today: the torn tail is repaired at
*load* time and reported through `repaired()` and the `tail-repaired`
record, not as a commit-time refusal. It is in the set so that a caller
matching on the vocabulary sees a named reason for the condition rather
than a generic one.

## The teeth

`components/northstar-agent-runtime/tests/test_witness_durability.py` —
**36 tests**, all behavioural: they count the calls the fake sink
recorded, or read the ledger's own records off disk.

| Group | Count | What it pins |
|---|---|---|
| `DurableConsumptionTests` | 7 | the consumption survives a restart; the replay after it is refused; the body survives; an unconsumed witness is still alive; the issuance number survives; the consumption is on disk before the call returns; the sink-raises case stays consumed and is never retried |
| `DurableLedgerChainTests` | 4 | the records are chained and gapless; an edited record breaks the chain; a truncated log is refused; a damaged record in the middle is refused, not skipped |
| `TornTailTests` | 6 | the torn tail is repaired and the repair names the witness; it is never silently forgiven; a fragment that names nothing is still named; the repair is in the chain; the ledger still works after a repair; the records before it are not lost |
| `InjectedClockTests` | 7 | the clock refuses a backwards instant by name; it never reports an older one; an equal instant is accepted; it cannot be advanced backwards; qualification and commit are refused by name; the refusal is its own reason; the clock may be the only source of the instant |
| `ExpiryTests` | 6 | an expired witness is refused at commit; one inside its window is committed; the window is bound in; the bound window is the grant's window at issue; the expiry is checked against the clock; a clock does not make an expired witness committable |
| `RefusalVocabularyTests` | 3 | the new reasons are in the closed set; the set is still closed; a non-int `now` without a clock is still malformed |

Two of them are **counterfactuals** — the shape that makes a tooth mean
something:

* `test_the_in_memory_ledger_loses_the_consumption_and_the_durable_one_does_not`
  runs the *same* sequence against the in-memory ledger (which lets the
  replay through) and against the durable ledger (which refuses it). The
  difference is the slice, not the test.
* `test_a_clock_does_not_make_an_expired_witness_committable` — a naive
  clock that only checked monotonicity would let the commit through,
  because the instant it is given is not backwards.

### RED before, GREEN after

The naive variant is the same module with three changes, and nothing
else: the consumption is not written to disk; the torn tail is truncated
without a repair record; the clock accepts an instant that moves it
backwards.

```
$ PYTHONPATH=<naive> python3 -m unittest test_witness_durability
FAIL: test_a_consumption_survives_a_restart
FAIL: test_a_replay_after_a_restart_is_refused
FAIL: test_a_sink_that_raises_leaves_the_witness_consumed_and_never_retried
FAIL: test_the_consumption_is_on_disk_before_the_call_returns
FAIL: test_the_in_memory_ledger_loses_the_consumption_and_the_durable_one_does_not
FAIL: test_a_clock_never_reports_an_instant_older_than_its_highest
FAIL: test_a_clock_that_moves_backwards_is_not_the_same_as_a_not_yet_valid_commit
FAIL: test_a_clock_that_moves_backwards_raises_by_name
FAIL: test_a_commit_with_a_backwards_clock_is_refused_by_name
FAIL: test_a_qualification_with_a_backwards_clock_is_refused_by_name
FAIL: test_the_backwards_refusal_is_its_own_reason_not_a_state_change
FAIL: test_a_torn_tail_is_never_silently_forgiven
FAIL: test_a_torn_tail_is_repaired_and_the_repair_names_the_witness
FAIL: test_a_torn_tail_that_names_no_witness_is_still_named
FAIL: test_the_repair_is_itself_in_the_chain
Ran 36 tests — FAILED (failures=15)

$ python3 -m unittest discover -s tests -p 'test_witness_durability.py'
Ran 36 tests — OK
```

**15 failures, 0 errors.** The five failures that are *not* in the
list above are the teeth that the naive variant passes: the chain
mechanics, the body persistence, the unconsumed witness, the issuance
number and the expiry checks — the parts the naive variant did not
change.

Two notes on the RED run, because they are the kind of thing that
inverts a result if it is not watched:

* The first RED run had **2 errors** instead of failures, because two
  chain tests indexed into a record list that the naive variant never
  grew (the consume record was never written). Those two tests were
  rewritten to use two *issue* records instead of an issue and a
  consume, so that a chain failure means "the chain is broken" and not
  "the consume record is missing". The error was not a failure of the
  teeth; it was a failure of the teeth's *fixture*.
* The `test_the_repair_is_itself_in_the_chain` error was a **real
  defect**, found by the teeth: the repair record landed on the same
  line as the torn fragment. The fix is the truncation described above.

### The installed-surface ratchet this slice's own module moved

Shipping `proposal_witness` into the runtime's installed surface moved
the module count by one. The prior slice (`94ab6b55`) re-measured four
of the five ratchets that pin that count — three inside the runtime
component and one in `tests/test_component_packaging_closure.py` — and
**missed the fifth**, in the repository's own test tree:
`tests/test_package_member_publication.py`, which pins the *flat* module
count (1614) and the *installed* count (1637).

It was not missed silently: W3's dispatch row flagged it by name
("packaging 33/34 with the one failure W12's runtime module-count pin
(1615 vs 1614, from `proposal_witness`)"), and the failure reproduced
identically in a clean worktree at the pre-slice HEAD. It is this
slice's own omission from the prior slice, so this slice fixes it:
1614 -> 1615 flat, 1637 -> 1638 installed.

The lesson is the one the ratchets exist to enforce: a count that a
slice moves must be re-measured in **every** place that pins it, and
the count is pinned in the repository's test tree as well as in the
component.

### The component suite, before and after

| | Count | Failures |
|---|---|---|
| baseline (before the change) | `Ran 21709 tests` | **3** |
| after (fresh worktree at the final HEAD) | `Ran 21709 + 36 = 21745 tests` | **3** |

The **3** failures in both runs are the r8 referee-attribution tests
(`test_r8_commit_attribution`, `test_r8_tests_ran_ownership`). They are
**not** this slice's: they are about other slices' manifests
(`agent-authorization-boundary`, `bughunter-finding-gate`,
`compaction-loss-bench`, `completion-proof`,
`constraint-survival-registry`, `memory-provenance-axis`,
`northstar-expand-search`, `refusal-hold-chain-close`,
`state-transfer-audit`) whose commits live on other branches, and they
fail identically at the pre-slice HEAD.

## What remains unproven

Named precisely, per the slice's instruction and q5's DO-NOT-ADMIT. The
prior slice's items 2 and 7 are now closed; the rest stand.

1. **No real provider.** Unchanged. The sink is a fake callable in every
   test. No network, no provider, no real deployment.
2. **At most once per witness — still not exactly once.** The durable
   ledger closes the *restart* hole: the consumption is on disk before
   the commit returns, so a process that dies after the commit does not
   lose it. What is **not** proved is exactly-once across a crash
   *during* the effect, or across two hosts writing the same ledger.
   A sink that performed the effect and then raised leaves the world
   changed with the witness consumed; the module reports the failure
   rather than re-offering the witness.
3. **Not wired into the live dispatch path.** Unchanged.
   `WitnessGate` is an adapter with a documented seam; no production call
   site was changed. The runtime loop's dispatch path (`loop.py`) is
   shared surface, and the slice's constraints forbid touching it.
4. **The closure graph is not derived from anything.** Unchanged.
5. **Effect classes are strings.** Unchanged.
6. **The revocation set is per-process.** Unchanged. A revocation issued
   by another process is not visible to this one, and the durable ledger
   does not carry revocations — only issuances and consumptions.
7. **The durable ledger is tamper-evident, not tamper-proof.** The chain
   is **unkeyed**: a writer that recomputes every hash can rewrite the
   log. The chain catches a torn tail, a truncated log and an edited
   record; it does not stop an attacker who rewrites the whole chain.
   Sealing the ledger under a key is `forward_seal_ledger.py`'s job and
   is not wired in.
8. **The clock is injected, not real.** No wall-clock is read anywhere:
   the instant is either a caller-supplied integer or the injected
   clock's reading. A clock that is *fed* a wrong instant from outside
   the process is not detected. The slice proves that the clock refuses
   to move *itself* backwards, and that the ledger's own record order
   cannot go backwards.
9. **One writer per ledger, in practice.** The sidecar lock serialises
   writers that go through this class, across threads and across
   processes on POSIX. It is an **advisory, cooperative** lock: a writer
   that ignores the lock file can still corrupt the log. The cross-
   process behaviour was not exercised by a test that forks; the tests
   exercise two ledgers over one path in one process.
10. **q5 DO-NOT-ADMIT is unchanged.** No admission claim was made or
    withdrawn. The `q5` adjudication is device-only and was not touched.

## Files changed

| File | Change |
|---|---|
| `components/northstar-agent-runtime/proposal_witness.py` | EXTENDED — the clock, the durable ledger, the two new reasons, the wiring |
| `components/northstar-agent-runtime/tests/test_witness_durability.py` | NEW — 36 teeth |
| `tests/test_package_member_publication.py` | the installed-surface ratchet this slice's own module moved (see below) |
| `docs/api/northstar-agent-runtime.md` | REGENERATED — the new public surface |
| `docs/design/proposal-witness-durability.md` | NEW — this document |
| `research_notes/keyword-pool-p0-dispatch-2026-12-15.md` | the dispatch row, updated with the evidence |
