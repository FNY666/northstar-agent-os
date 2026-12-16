# A durable revocation set and a cross-process lock for the proposal-to-commit witness

Marker: W12-NEXT-20261216-0455 · keyword-pool P0-1 slice 3 (2026-12-16)
· follows `docs/design/proposal-witness-durability.md` (slice 2) and
`docs/design/proposal-witness.md` (slice 1)
· aligns with advisor q5 G3 FAIL.

## The slice

Slice 2 named four things it had not proved. This slice closes two of
them — the two the card names — and names the two it does not.

* **(a) A durable revocation set.** The revocation set lived in the
  `Authority`, which is per-process. A grant revoked before a restart
  was **not** revoked after it, and a witness qualified before the
  restart was committable after it. The revocation is now a record in
  the same ledger as the consumption, so it survives the restart, and a
  replay of a revoked witness after the restart is refused.
* **(b) The cross-process lock, exercised for real.** The sidecar lock
  was implemented and asserted only in-process. Two forked processes now
  contend on it: exactly one consumption wins, the loser is refused **by
  name**, and a writer that ignores the lock is **detected** on the next
  open — the chain/head mismatch is named — rather than silently
  corrupting the log.

The sink-raises semantics stay unchanged: an effect-then-raise leaves
the witness consumed, is reported as such, and is never retried.

## What was built

Everything is in `components/northstar-agent-runtime/proposal_witness.py`,
extended in place. No new module, so the installed surface is unchanged.

### The revocation is a record

A new record kind, `RECORD_REVOKE`, joins `issue`, `consume` and
`tail-repaired` in the log. The record's `body` says **what** it
revokes, and the distinction matters:

| body | meaning |
|---|---|
| `{"revokes_grant": id}` | every witness issued under that grant is revoked |
| `{"revokes_witness": id}` | exactly that witness is revoked |
| `{"grant_of": id}` | **provenance, not a revocation** — the grant the revoked witness belonged to |

The third key is the one that was wrong in the first implementation. A
witness-level revocation initially recorded its witness's grant as
`{"grant": id}`, and the replay folded that into the revoked-grant set —
so revoking **one** witness killed **every** witness under the same
grant. The teeth caught it (`test_a_witness_level_revocation_does_not_revoke_its_neighbour`),
and the fix was to separate the two facts: `grant_of` records where the
witness came from, `revokes_grant` records what was revoked. A
revocation that names one witness is a different fact from a revocation
that names a grant, and it must not have the other's effect.

### Two revocations, two reasons

The prior slice already refused a revoked grant with
`REASON_REVOKED` ("grant revoked"), through the projection's `revoked`
field. That check is **unchanged** — it is where a grant's own
revocation state lives.

A **witness-level** revocation is a different fact and gets its own
reason, `REASON_WITNESS_REVOKED` ("witness revoked"), and its own check,
placed **before** the consume so that the refusal does not burn the
witness. The two are deliberately **not** merged: a refusal that cannot
tell them apart cannot be acted on. And the grant-level check is not
duplicated in the new check — checking it twice would make one of the
two untestable, because the mutant that removes either copy would
survive while the other still refuses.

### The revocation of a consumed witness is reported by name

`Authority.revoke_witness` returns **what happened**, not a boolean:

| outcome | meaning |
|---|---|
| `"revoked"` | the witness was live and is now revoked |
| `"already consumed"` | the witness was already consumed — the revocation is still **recorded**, but the witness was already dead |
| `"unknown"` | no such witness was ever issued |

A revocation that arrives after the fact is a fact about the history, so
it is written to the log rather than dropped — but it is not silently
accepted: the caller is told which of the three happened.

### An unrevoke does not undo a durable revocation

`Authority.unrevoke` still clears the in-process set, but it does **not**
undo the durable one. The log is append-only and there is no
"un-revoke" record. A revocation that can be taken back is a revocation
that can be forgotten, and the durable set exists precisely so that a
revocation cannot be forgotten by a process that did not issue it.

### The head is re-read under the lock

This is the part the cross-process test forced into the open.

The sidecar lock makes **read-decide-append** safe only if the read
happens *inside* the critical section. The first implementation decided
on the ledger's **in-memory** state and appended onto the head it
remembered. Two processes therefore both believed they were the one
that consumed the witness, and **both** returned `True` — the second
process's write landed on a stale head and broke the chain.

The fix is the shape the rest of the repo already uses
(`ledger_concurrency.py`, `durable_run/event_store.py`): under the
lock, the log is **re-read**, the state is rebuilt from it, and the
decision is made on the log's own state. The refresh is also the
**detector**: a writer that ignored the lock left a record whose
predecessor is not the head; the refresh replays the log, the chain
does not close, and the mismatch is **named** —
`REASON_CHAIN_MISMATCH` ("witness ledger chain does not match its
head") — instead of a log that silently lost a record.

A reader refreshes too. A reader that answers from its own stale copy
would report a witness as unconsumed after another process consumed it,
so `TrustedSink.commit` refreshes the ledger before it reads.

The refresh is **skipped when the log has not moved**: the common case
is one process writing alone, and re-reading the whole log on every
append would make the append cost the size of the log.

### A whole record that lost its newline is not a fragment

This slice found a **real defect** in the prior slice's torn-tail
handling, and the fix is the classification `durable_run/event_store.py`
already uses.

The prior slice treated any unparseable last line as a *fragment*: a
write that did not finish. But a line can be unparseable for a second
reason — it can be a **whole record that lost its newline**. The two
need **opposite** repairs: a fragment is dropped, and a whole record is
**kept** and given its terminator back.

The file's own termination tells them apart. An append writes one whole
line terminated by a newline, so a final line with **no** terminating
newline is either a write that did not finish or a whole record whose
terminator was lost. The distinction is not cosmetic: dropping a whole
record loses a witness that **was** successfully issued (and, in this
slice, a revocation that was successfully written), and keeping a
fragment leaves a line that is neither.

The prior behaviour was worse than either: the unterminated whole record
was dropped on reopen, and the **next append landed on it and merged
with it**, producing one line that was neither record. The log was
wedged permanently — every later read failed closed, with no repair
path.

The teeth pin all three: a fragment is truncated and named by a
`tail-repaired` record; a whole record that lost its newline is kept and
given its newline back; and the log is still writable afterwards.

### The identity a torn fragment can name

For the repair to name what the fragment claimed, the identity has to
be in the part of the line that survives a cut. The prior slice's
`as_line` claimed to write `witness_id` first, but it passed
`sort_keys=True`, and `sort_keys` put `body` first — and a body is
long enough that a fragment never reached the identity. **The claim was
false and the docstring said it was true.**

The record now has a `subject` field — what the record is *about*: the
witness for an issue or a consume, the grant or the witness for a
revocation — and it is written **first**, with `sort_keys=False`. The
**hash** is unaffected: it is computed over the canonical (sorted) form,
so the line order is a property of the file format, not of the chain.
Records written before this field existed still load: the subject
defaults to the witness id.

## The teeth

`components/northstar-agent-runtime/tests/test_witness_revocation.py` —
**34 tests**, all behavioural. They count the fake sink's calls, read
the ledger's own records off disk, or ask a **forked process** what it
saw.

| group | tests | what they pin |
|---|---|---|
| `DurableRevocationTests` | 19 | the revocation survives a restart; a revoked witness is refused after it; an unrevoke does not undo it; the revocation of a consumed witness is reported by name and still recorded; a torn revocation tail is named |
| `CrossProcessLockTests` | 8 | two forked processes contend and exactly one consumption wins; the loser is refused by name; a rogue writer is detected on the next open **and** by the writer that follows it; a second process sees the first's consumption and revocation |
| `RevocationVocabularyTests` | 3 | the new reasons are in the closed vocabulary; a witness revocation is not a grant revocation |

The counterfactuals are measured side by side rather than asserted:
`test_the_in_memory_authority_forgets_the_revocation_and_the_durable_one_does_not`
runs the same scenario against the in-memory authority and against the
durable one, and requires the first to commit and the second to refuse.

### RED before, GREEN after

The naive variant is the same module with five changes and nothing
else:

1. the revocation is kept in memory only, never written to the log;
2. the witness-level revocation check at commit is switched off;
3. `consume` does not refresh the log under the lock;
4. `_append_locked` does not refresh the log;
5. `issue` does not refresh the log.

**RED: `Ran 34 tests, FAILED (failures=17)`** — 17 named failures, 0
errors. **GREEN after: `Ran 34 tests, OK`** — 34/34.

The prior slice's teeth pass unchanged: 52 + 36 + 34 = **122/122**.

### What the RED run found

The RED run was not the first thing to find a defect — the teeth were.
Two of them are worth keeping:

* **The witness-level revocation killed its neighbours.** The teeth
  caught it, and the fix separated `revokes_grant` from `grant_of`.
* **The cross-process contention let both processes win.** Only the
  forked test could show this; the in-process tests could not. The fix
  moved the read-decide-append inside the lock, on the log's own state.

### The forked test's own traps

Three failures here were in the **harness**, not the feature, and each
is worth recording because each would have looked like a verdict:

* **The forked child could not talk to the parent.** Python's file
  descriptors are non-inheritable by default (PEP 446), so `os.execv`
  closed the pipes: every read came back empty and the test reported
  "no result" rather than "the child could not speak". The pipes are
  now made inheritable explicitly, and the readiness byte is **checked**
  rather than assumed.
* **A shared pipe and a forked child deadlock.** The parent read the
  readiness bytes from a pipe the children never wrote to, and hung
  until the harness killed it. Each child now has its own result pipe,
  and the readiness byte is read from that pipe.
* **`os.read(fd, b'g')` is a `TypeError`.** The count is an integer, not
  a byte string. The child died on the go signal, and the parent's read
  returned empty.

## The counts

| | count | failures |
|---|---|---|
| component suite, baseline (before this slice) | `Ran 21745 tests` | **3** |
| component suite, after (fresh worktree at the final HEAD) | `Ran 21745 + 34 = 21779 tests` | **3** |

The **3** failures in both runs are the r8 referee-attribution tests
(`test_r8_commit_attribution`, `test_r8_tests_ran_ownership`). They are
about **other** slices' manifests and fail identically at the
pre-slice HEAD.

The repo gates at the final HEAD: `Ran 86 tests, FAILED (failures=4)` —
the four are pre-existing and not this slice's: two are the ancestor
`29b5f630`'s unscanned `fuzz/fuzz_run_contract.py`, and two are
`test_agent_text_rules`'s slice-naming rule, which fires on the same
ancestor.

## What remains unproven

Named precisely, per the card and q5's DO-NOT-ADMIT.

1. **No real provider.** Unchanged. The sink is a fake callable in every
   test. No network, no provider, no real deployment.
2. **No exactly-once claim beyond the model.** Unchanged. Exactly-once
   across a crash *during* the effect, or across two hosts writing the
   same ledger, is not proved and not claimed. The cross-process test
   proves that **two processes contending on one ledger** produce one
   consumption; it does not prove that the effect happened once, because
   the effect is a fake callable in this process.
3. **Not wired into the live dispatch path.** Unchanged.
   `WitnessGate` is an adapter with a documented seam; no production
   call site was changed. The runtime loop's dispatch path (`loop.py`)
   is shared surface, and the slice's constraints forbid touching it.
4. **The closure graph is not derived from anything.** Unchanged.
5. **Effect classes are strings.** Unchanged.
6. **The revocation set is durable, but the *authority* is not.** The
   grant, its epoch, its policy digest and the authority's own
   constraints still live in the `Authority`, which is per-process. A
   **grant** that was *changed* (not revoked) before a restart is not
   detected after it. The revocation is durable; the rest of the
   authorisation state is not, and the slice did not make it so.
7. **The ledger is tamper-evident, not tamper-proof.** The chain is
   **unkeyed**: a writer that recomputes every hash can rewrite the log.
   The chain catches a torn tail, a truncated log and an edited record;
   it does not stop an attacker who rewrites the whole chain. Sealing
   the ledger under a key is `forward_seal_ledger.py`'s job and is not
   wired in.
8. **The sidecar lock is still advisory and cooperative.** The forked
   test proves the lock **works** between two processes that use it. It
   does not make the lock mandatory: a writer that ignores the lock file
   can still write, and what it wrote is then **detected** (by name)
   rather than prevented. The detection is a refusal to load, not a
   refusal to write.
9. **The refresh is not a transaction.** The lock is taken per
   operation, not per transaction. A caller that issues two witnesses
   and consumes them separately is protected per operation; a caller
   that needs both-or-neither is not.
10. **The clock is injected, not real.** Unchanged. No wall-clock is
    read anywhere: the instant is either a caller-supplied integer or
    the injected clock's reading. A clock that is *fed* a wrong instant
    from outside the process is not detected.
11. **q5 DO-NOT-ADMIT is unchanged.** No admission claim was made or
    withdrawn. The `q5` adjudication is device-only and was not
    touched.

## Files changed

| File | Change |
|---|---|
| `components/northstar-agent-runtime/proposal_witness.py` | EXTENDED — the revocation record, the witness-level check, the refresh under the lock, the newline-loss classification, the `subject` field |
| `components/northstar-agent-runtime/tests/test_witness_revocation.py` | NEW — 34 teeth |
| `docs/api/northstar-agent-runtime.md` | REGENERATED — the new public surface |
| `docs/design/proposal-witness-revocation.md` | NEW — this document |
| `research_notes/keyword-pool-p0-dispatch-2026-12-15.md` | the dispatch row, updated with the evidence |
