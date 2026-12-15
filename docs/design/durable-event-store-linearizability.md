# The durable-run event history was not linearizable

*Component:* `components/northstar-durable-run/`
*Module:* `event_store.py` (`EventStore.append_event`, `EventStore.append_next`)
*Caller:* `runner.py` (`DurableRunner._append`)
*Tests:* `components/northstar-durable-run/tests/test_event_store_concurrency.py`
*Slice:* Northstar#2 (window-allocation-20261215.md), branch `batch-173-moltbook-absorb`

## 1. The gap this closes

`EventStore` is the durable run's authority. `verifier.py` reads
`derive_state` to decide whether a run finished, `runner.py` replays it to
resume, and `evaluation.py` builds its fixtures from it. The history is
append-only, and every event carries a `sequence` that must be contiguous
from 1.

`append_event` did a **read-decide-write with no lock**:

```python
events = self._events()                 # read
...
expected_sequence = len(events) + 1     # decide
...
with self._path.open("ab") as stream:   # write
    stream.write(line)
```

Two writers that overlap between the read and the write both read a history
of length N, both compute sequence N+1, and both append it. The history then
holds two events with the same sequence, and **every later read of it fails
closed**:

```
ValueError: event sequence is not contiguous
```

There is no repair path. The corruption is in the append-only file itself:
the duplicate sequence is already on disk, and `_derive` rejects the history
before any caller can see it. The whole run is unreadable, and it stays
unreadable.

## 2. What was measured, before anything was changed

**Direct, on the store** (`EventStore`, two threads, distinct idempotency
keys, 20 trials): **5 of 20** trials produced `sequences == [1, 2, 2]`, and
`derive_state` then failed closed on the history.

**Through the real runner** (`DurableRunner.execute` racing
`DurableRunner.cancel` — the supervisor-cancels-while-a-worker-executes
shape, 120 trials): **1 of 120** trials corrupted the history, with *both*
`execute` and `cancel` failing:

```
seqs=[1, 2, 3, 4, 5, 5] UNREADABLE ValueError: event sequence is not contiguous
exec=ValueError: event sequence is not contiguous cancel=ValueError: event sequence is not contiguous
```

The rate is low because the race window is narrow — but the outcome is
terminal for the run, and the window is opened by exactly the shape the
system is built for: a supervisor cancelling a running worker.

**A second, distinct defect, found while measuring the first.** The runner
derives its own sequence from an *unlocked* read:

```python
history = self.store.read_history(self.run.run_id)   # unlocked
...
event = self._event(event_id=f"event-{len(history) + 1:06d}",
                    sequence=len(history) + 1, ...)
persisted = self.store.append_event(event)
```

A competitor that commits between that read and the append makes the
runner's sequence stale, and the store then refuses the runner's own event:

```
execute -> RAISED ValueError : event sequence must be the next contiguous sequence
```

So even with the corruption closed, a legitimate event was being lost to a
race the writer cannot see. Both defects are the same root cause: the
sequence is decided **outside** the append's critical section.

## 3. What this slice adds

**A sidecar lock on the append** (`_EventFileLock`). The lock file is
`<history path>.lock`, opened and never renamed or deleted — deleting it
reopens the inode-replacement race the lock exists to close, the same rule
`_LeaseFileLock` already follows in `runner.py`. Two layers: a
`threading.Lock` always held (threads of this process) and an
`fcntl.flock(LOCK_EX)` held where POSIX provides it (cooperating processes
on the host). The lock is on a **sidecar**, so a reader of the history is
never blocked, and the history's inode is never replaced under a reader.

The whole read-decide-write is now **one critical section**. The history
can no longer hold a duplicate sequence, so it can no longer become
unreadable.

**A store that derives the sequence** (`append_next`). A caller that cannot
know the next sequence — because another writer may commit first — is not
forced to guess one and then be refused for guessing. `append_next` derives
the sequence *and* the event id inside the critical section and returns the
event that was **persisted**, so a caller cannot mistake its own draft for
the truth. `DurableRunner._append` now uses it.

**The derived identity is a placeholder, not a claim.** A second defect
surfaced while measuring the first one, and it is a defect of the *fix* if
left alone:

`DurableRunner._append` builds its draft from an **unlocked** read
(`history = self.store.read_history(...)`, then
`event_id=f"event-{len(history) + 1:06d}"`). If another writer commits in
between, the runner's draft carries an event id that is **already taken**.
The first version of `append_next` compared the draft's id against the
persisted events and refused it:

```
ValueError: event_id conflicts with existing event
```

That is a **spurious rejection of a legitimate event in exactly the race
the derived id exists to survive** — the same defect class the slice set
out to remove, reintroduced one layer up. Measured directly:

```
append_next -> RAISED ValueError : event_id conflicts with existing event
```

The fix: the draft's event id is a **placeholder** (the store derives the
real one), so it is not compared against the persisted events at all. What
must be unique is the **derived** id — and that one is checked, because
`append_event` lets its caller choose an id, which may be the one the next
derived append would use. Without that check the store writes two events
with the **same** id into the history:

```
persisted: 2 event-000002
ids on disk: ['event-000002', 'event-000002'] DUPLICATE
```

So the derived id is refused on collision, and the stale draft id is not
refused. Both behaviours have a tooth (§4).

**An honest degradation report.** `EventStore.cross_process_serialized` says
whether the append is serialized across *processes* (true on POSIX, false
where `fcntl` is absent), the same shape as
`LeaseManager.cross_process_serialized`. The store never claims more than
it has.

### What each entry point now promises

| Entry point | The caller pins the sequence | Under a concurrent writer |
|---|---|---|
| `append_event` | yes | exactly one commits; the other is **refused** |
| `append_next` | no — the store derives it | **both** commit, with contiguous sequences, and no event is lost |

Neither promise is "the file stays intact": both promise that the *history
stays readable*, which is the property that was broken.

## 4. Teeth

`components/northstar-durable-run/tests/test_event_store_concurrency.py`,
**16 tests**.

**RED before the fix.** The same test file run against the pre-fix module
(`git show HEAD~1:.../event_store.py`, in a scratch tree) gives **4–16
failures and 15 errors** over the 16 tests, depending on the interleaving.
The errors are stable at 15 — every `append_next` tooth errors with
`AttributeError`, because `append_next` does not exist in the pre-fix
module. The failure count varies because the race is a race: it only
loses the interleaving by luck.

That variance is the point of the teeth, and it was measured rather than
assumed. The core tooth
(`test_two_writers_at_the_same_sequence_cannot_both_commit`) was, in its
first form, a **coin flip**: 10 runs against the pre-fix module gave 10
`FAILED` and 10 `OK`. A tooth that fires half the time is not a tooth. It
now runs the race in **25 rounds** and asserts every round, and against
the pre-fix module it is **20/20 RED**; against the fixed code it is
**20/20 GREEN**. The cross-process tooth is **15/15 RED** without any
change, because a forked pair releases through a barrier rather than
racing the GIL.

The core tooth fails with the corruption itself:

```
AssertionError: Lists differ: [1, 2, 2] != [1, 2, 3]
the history must keep contiguous sequences, got [1, 2, 2]
```

and with both writers committing:

```
AssertionError: 2 != 1 : exactly one writer may commit in round 0, got {0: 'committed', 1: 'committed'}
```

**GREEN after the fix**: 16/16, and 10/10 runs of the whole file are green.

The teeth are:

- `test_two_writers_at_the_same_sequence_cannot_both_commit` — two threads,
  one sequence, **25 rounds**: **exactly one** commits (asserts the
  *direction*, not just that something was refused), the sequences on disk
  are `[1, 2]`, and the history still replays. 25 rounds because a single
  round only loses the interleaving by luck.
- `test_a_committed_history_keeps_contiguous_sequences_under_load` — four
  writers over twelve rounds; asserts the *shape* of the file every round,
  because a single race can pass by luck.
- `test_two_processes_cannot_commit_the_same_sequence` — **two forked
  processes** released together through a `multiprocessing.Barrier`, each
  reading the history *before* the barrier so both compute the same next
  sequence. This is the tooth for the `flock` layer specifically: the
  in-process thread lock cannot help across a process boundary.
- `test_the_sidecar_lock_file_is_stable_and_never_deleted` — the lock file
  keeps its inode across appends.
- `test_the_reader_is_never_blocked_by_the_writer` — the lock is a separate
  inode from the history.
- `test_append_next_derives_the_sequence_inside_the_lock` — the returned
  event carries the derived sequence and event id; the draft's own sequence
  is *not* what was written.
- `test_append_next_accepts_a_draft_whose_event_id_is_stale` — a draft
  whose sequence *and* event id are both stale (computed from a one-event
  read) is accepted and stamped with the derived pair; this is the tooth
  for the second defect above.
- `test_append_next_refuses_a_derived_id_that_collides` — a caller-chosen
  id that squats on the next derived id is refused, so the history never
  holds two events with the same id.
- `test_append_next_is_idempotent_for_the_same_key`,
  `test_append_next_refuses_a_conflicting_key`.
- `test_append_next_refuses_a_wrong_input_without_a_traceback` — `None`,
  `42`, `"event"`, `[]`, `{}` all raise `ValueError`, no traceback.
- `test_append_next_rejects_an_illegal_transition` — `planned -> finished`
  is refused and the rejected event never lands.
- `test_without_fcntl_the_store_reports_thread_serial_only` /
  `test_posix_reports_cross_process_serialization` — the degraded platform
  is reported, never silently stronger.

### Mutants

Ten mutants, each required to make a **named** test go RED, each reverted
afterwards, with the fixed file restored byte-for-byte (sha256-compared):

| Mutant | Killed by |
|---|---|
| M1 — lock removed from `append_event` | `test_two_processes_cannot_commit_the_same_sequence` |
| M2 — lock removed from `append_next` | `test_two_processes_cannot_commit_the_same_sequence` |
| M3 — derived sequence ignored | `test_append_next_derives_the_sequence_inside_the_lock` |
| M4 — idempotency check removed | `test_append_next_is_idempotent_for_the_same_key` |
| M5 — idempotency conflict no longer refused | `test_append_next_refuses_a_conflicting_key` |
| M6 — wrong-input check removed | `test_append_next_refuses_a_wrong_input_without_a_traceback` |
| M7 — lock file deleted after use | `test_the_sidecar_lock_file_is_stable_and_never_deleted` |
| M8 — `cross_process_serialized` always claims true | `test_without_fcntl_the_store_reports_thread_serial_only` |
| M9 — stale draft id treated as a conflict | `test_append_next_accepts_a_draft_whose_event_id_is_stale` |
| M10 — derived-id collision no longer refused | `test_append_next_refuses_a_derived_id_that_collides` |

**10/10 killed, 0 survivors.**

M1 and M2 survived the first run. Both removed only the *flock* layer — the
in-process `threading.Lock` still serialized the threads, so a
thread-only tooth could not see them. The cross-process tooth (a forked
writer pair) was written for exactly that reason and killed both.

## 5. Counts

| Run | Before | After |
|---|---|---|
| `components/northstar-durable-run` suite | 231 tests, OK | **247 tests, OK** (231 + 16 new) |
| `tests/test_event_store_concurrency.py` | — | 16 tests, OK |
| `tests/test_ci_compile_coverage.py` | — | 12 tests, OK |
| `tests/test_documentation.py` | — | 3 tests, OK |
| `tests/test_docbuild.py` + `tests/test_shipped_module_docs.py` | 22 tests, OK | 22 tests, OK (after `docbuild.py build` regenerated `docs/api/northstar-durable-run.md`) |
| `tests/test_duplicate_definitions.py` (my files) | — | 0 top-level duplicates, 0 class shadows |
| Real runner, competitor committing inside the window | — | 0 failures / 40 trials; sequences contiguous, event ids unique, projection readable |

The API page for the component had to be regenerated: adding the public
methods `next_sequence`, `append_next` and `cross_process_serialized` made
`docs/api/northstar-durable-run.md` stale, which `tests/test_docbuild.py`
and `tests/test_shipped_module_docs.py` both detect. The regeneration
touched **only** that one page (`git status --short docs/api/`).

### Pre-existing failures, not caused by this slice

The repository-wide suite is red in this tree for reasons that predate the
slice. Each was checked against a **pristine worktree at HEAD**
(`/home/muse-newapi/w12tmp/n2/pristine`), which reproduces the same
failures:

| Failure | Pristine HEAD | Cause |
|---|---|---|
| `test_agent_text_rules` — commit `29b5f630` does not start with `B173 ` | same 2 failures | an ancestor commit's subject, not this slice's |
| `test_agent_text_measurements` — drift checks | same failures | another window's WIP (`tests/agent_text_measurements.py`) |
| `test_docbuild` — broken internal markdown links | same failure | the untracked `base/` tree (dated 2026-12-13), which is not mine |
| `test_delivery_bundle_hygiene`, `test_duplicate_definitions` | same failures | pre-existing at HEAD |

The three failures this slice **did** cause (all three in
`tests/test_docbuild.py` / `tests/test_shipped_module_docs.py`) were fixed
by regenerating the component's API page.

## 6. What this slice did NOT do

- **The `docs/gap-design-review.md` Gap 1 design is still open.** Slice 1 of
  `docs/os-implementation-plan.md` (the greenfield `agent_process.py` process
  ledger) is **blocked**, not started: the review's verdict on Gap 1 is
  "needs revision", and two of its findings are marked *blocks
  implementation* (supervisor death between commit and dispatch; lease
  fencing unproven at every effect boundary). This slice deliberately took a
  **disjoint** face — the durable-run history that already exists — rather
  than implement a blocked design.
- **A step may still land after its run reached a terminal status.**
  Measured: `run.cancelled` at sequence 3, then `step.planned`,
  `step.started` and `step.finished` at sequences 4-6, all accepted, with the
  projection reporting `cancelled` alongside a `finished` step:

  ```
  {'status': 'cancelled', 'sequence': 6, 'steps': {'s1': {'status': 'finished', 'sequence': 6}}}
  ```

  `_apply_event` gates `checkpoint.created` on an active run but not the
  `step.*` events, and the step's own transition rules (`planned -> running
  -> finished`) are legal on their own. This is a **semantic** gap — the
  contract prose in `docs/process-supervisor-contract.md` says terminal
  states are terminal — and it is a different defect from the corruption
  closed here. **Recorded as still open; not fixed by this slice.**
- **The `run.created` event is not required to be first.** Measured: a
  history whose first event is `run.started` is accepted, and its derived
  status is `running`. The check in `_apply_event` (`current == "planned"`
  and `event.sequence != 1`) only fires when a `run.created` *is* present
  and late. **Recorded as still open.**
- **`EventStore` is not yet a cross-*host* authority.** The flock serializes
  cooperating processes on one host; across hosts the history is not
  serialized, and nothing here claims it is.
