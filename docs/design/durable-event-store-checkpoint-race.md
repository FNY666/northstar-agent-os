# A checkpoint could describe a history that no longer existed

**Component:** `components/northstar-durable-run`
**Slice:** the checkpoint write path of the event store
**Status:** implemented, measured, teeth green

## 1. The gap this closes

`EventStore.create_checkpoint` derived the run's state and then wrote the
checkpoint, with **no lock in between**:

```python
state = self.derive_state(run_id)          # unlocked
checkpoint = {..., "sequence": state["sequence"], ...}
...                                         # unlocked
os.replace(temporary, self._checkpoint_path)  # unlocked
```

The append itself is locked — that was the previous slice — so the
history is sound. But the *checkpoint* was derived from a snapshot of
the history and written later, with a window in between. Two writers
could interleave:

1. writer A derives the state at sequence 1;
2. writer B appends an event (sequence 2) and writes a checkpoint at
   sequence 2;
3. writer A writes its checkpoint at sequence 1 — **overwriting** the
   newer one.

The checkpoint on disk then described a history that no longer existed,
and it stayed there until the next checkpoint happened to overwrite it.

This is worth fixing on the store's **own** terms, not on new terms:
`restore` already refuses a checkpoint that is not equal to the replayed
history ("checkpoint is stale relative to event history"). So a stale
checkpoint is, by the store's own definition, **worthless** — and the
store was leaving a worthless checkpoint on disk and calling it a
checkpoint. The fix is to derive the state and write the checkpoint
inside the same lock the append takes, so the checkpoint's sequence can
never be older than the history it describes.

## 2. What was measured, before anything was changed

Two writers, each deriving its state and then writing its checkpoint,
with the append landing in between:

```
A checkpointed seq: 1 | B checkpointed seq: 2
ON DISK: sequence = 1 | history length = 2
STALE ON DISK
restore -> RAISED ValueError : checkpoint is stale relative to event history
```

The checkpoint on disk was at sequence 1 while the history was at
sequence 2, and the store refused to restore from it.

**Reachability through the real runner.** Measured, and reported
honestly: the runner path did **not** reproduce it. `execute()` writes
its checkpoint after a `step.finished`, and a concurrent `cancel()` makes
the subsequent `checkpoint.created` event illegal, so the checkpoint
write is never reached:

```
trial 0 no checkpoint on disk (execute -> ok )
...
stale checkpoints: 0 /20
```

The same was true for the lease-takeover variant. So this defect is
reachable through the **store's public API** (which is what the store
promises to be correct on) but was not observed through the runner's
current call pattern. It is recorded as such rather than overclaimed.

## 3. What this slice adds

`create_checkpoint` now derives the state and writes the checkpoint
inside the store's append lock:

```python
with self._file_lock:
    state = self.derive_state(run_id)
    checkpoint = {...}
    ...  # temp file, fsync, atomic rename
    os.replace(temporary, self._checkpoint_path)
    return checkpoint
```

Two properties follow:

- **The checkpoint never goes backwards.** Its sequence is derived and
  written under one lock, so no writer can advance the history between
  the two.
- **The checkpoint is still written atomically.** The write is temp
  file → fsync → rename, so a reader never sees a half-written
  checkpoint. The atomicity is unchanged; only the *scope* of the
  critical section grew.

The lock is held across the checkpoint write itself. That is deliberate:
the write is a temp-file rename, so it does not block on the history,
and holding the lock is what makes the "never goes backwards" property
true rather than merely likely.

## 4. Teeth

`components/northstar-durable-run/tests/test_event_store_checkpoint_race.py`,
**5 tests**.

**RED before the fix.** The same test file against the pre-fix module
(`git show HEAD:.../event_store.py`, in a scratch tree): **1 failure**.

```
AssertionError: 1 != 2 : the checkpoint on disk describes an older history
```

**GREEN after the fix**: 5/5, and the component suite is 265/265.

The teeth are:

- `test_a_checkpoint_never_overwrites_a_newer_one_with_an_older_one` — the
  core tooth. The interleaving is **forced**: the first writer's state
  derivation is held open until the second writer has appended and
  checkpointed. The checkpoint on disk must then describe the *current*
  history, and must restore cleanly.
- `test_the_checkpoint_never_goes_backwards_under_a_race` — 25 rounds;
  the checkpoint on disk must never be older than the history, and must
  restore cleanly every round.
- `test_the_checkpoint_written_is_the_one_on_disk` — the returned
  checkpoint must be the one that landed, so a caller cannot get a
  different (older) view than the file holds.
- `test_a_checkpoint_of_an_empty_history_still_fails_closed` — the
  existing rule is unchanged.
- `test_the_checkpoint_is_written_atomically` — the checkpoint parses,
  and no temporary files are left behind.

### Mutants

Four mutants, each required to make a **named** test go RED, each reverted
afterwards, with the fixed file restored byte-for-byte (sha256-compared):

| Mutant | Killed by |
|---|---|
| C1 — the checkpoint is not taken under the lock | `test_a_checkpoint_never_overwrites_a_newer_one_with_an_older_one` |
| C2 — the state is derived before the lock is taken | `test_a_checkpoint_never_overwrites_a_newer_one_with_an_older_one` |
| C3 — the checkpoint sequence is one behind | `test_the_checkpoint_written_is_the_one_on_disk` |
| C4 — the checkpoint is not written atomically | `test_the_checkpoint_is_written_atomically` |

**4/4 killed, 0 survivors.**

C1 and C2 are both "the checkpoint is not derived and written under one
lock", and they are different ways of saying it: C1 removes the lock
altogether, C2 takes the lock but derives the state *before* it. Only
the second one is the shape the fix actually guards against — a review
that only read the diff would have seen `with self._file_lock:` and
assumed the derivation was inside it.

## 5. Counts

| Run | Before | After |
|---|---|---|
| `components/northstar-durable-run` suite | 260 tests, OK | **265 tests, OK** (260 + 5 new) |
| `tests/test_event_store_checkpoint_race.py` | — | 5 tests, OK |
| Stale checkpoint, two writers | `ON DISK: sequence = 1 \| history length = 2` — STALE | on-disk sequence == history length; `restore` succeeds |
| `docs/api/northstar-durable-run.md` | — | regenerated (one added docstring line) |

## 6. What this slice did NOT do

- **The step-after-terminal hole is still open.** A step may still land
  after its run reached a terminal status: measured through the real
  runner, a `run.cancelled` at sequence 5 followed by `step.finished` at
  sequence 6, with the projection reporting `cancelled` alongside a
  `finished` step. It is a **semantic** gap: it needs a contract
  decision about which status gates a step, and the prose that would
  answer it is `docs/process-supervisor-contract.md` — the **blocked**
  Gap 1 design. **Recorded, not fixed.**
- **The `run.created` event is still not required to be first.** A
  history whose first event is `run.started` is accepted. Measured: it
  is **not reachable through the runner** — `execute()` always writes
  `run.created` first. **Recorded, not fixed.**
- **The `docs/gap-design-review.md` Gap 1 design is still open**, so
  Slice 1 of `docs/os-implementation-plan.md` remains **blocked** and was
  NOT started.
- **The store is still not a cross-host authority.** The flock
  serializes cooperating processes on one host; across hosts the history
  is not serialized.
- **A checkpoint is not a second source of truth.** It is a cache of the
  replayed history, and `restore` still refuses any checkpoint that does
  not match the history exactly. This slice stops the store writing a
  checkpoint that is already worthless; it does not change what a
  checkpoint means.
