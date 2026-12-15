# The durable-run event history mistook a torn tail for corruption

**Component:** `components/northstar-durable-run`
**Slice:** the read and repair path of the append-only event history
**Status:** implemented, measured, teeth green

## 1. The gap this closes

The event history is appended one whole line at a time, each line
terminated by a newline. The *write* and the *read* are not mutually
exclusive: the writer's lock is on a **sidecar** file, so a reader never
blocks on a writer — that is deliberate, and it is why a reader is never
stalled by a long write.

But it also means a reader can legitimately catch a write **in flight**
and see the file with a half-written final line. Before this slice, that
was reported as corruption:

```
ValueError: event history contains an invalid event at line 291
```

That is a false alarm about a history that is perfectly fine once the
writer finishes. It is the mirror image of the append's own failure: the
sidecar lock makes the writer correct and the reader naive.

The worse consequence is on the writer's side, and it is permanent. A
write interrupted mid-way (an interrupted process, not merely a reader
racing) leaves a fragment with no terminating newline. The **next**
append was written on top of it, and the two **merged** into a line that
is neither event:

```
append -> RAISED ValueError : event history contains an invalid event at line 2
```

From that point the history is wedged: every read fails closed, and
there is no repair path, because the damage is in the append-only file
itself.

## 2. What was measured, before anything was changed

**The reader race.** A reader loop and a writer loop on one history,
five trials:

| Trial | Reads | Reader failures |
|---|---|---|
| 0 | 2,684 | 2 |
| 1 | 2,607 | 0 |
| 2 | 2,830 | 1 |
| 3 | 2,982 | 4 |
| 4 | 2,399 | 1 |
| **Total** | **13,502** | **8** |

Every failure was the same shape, and the error message named a line
that was in fact the **last** one — the line still being written. The
snapshot of the bytes the reader actually saw confirms it: the final
line was a **prefix** of a complete event line, and the file did not end
with a newline:

```
bad line 1268 (JSONDecodeError); total lines seen: 1268
   text ends with newline: False
   last line repr: '{"blob_ref":null,"event_id":"event-001268","event_type":"step.planned",...
```

**The interrupted writer.** A fragment written without its newline, then
one more append:

```
read_history -> RAISED ValueError : event history contains an invalid event at line 2
append       -> RAISED ValueError : event history contains an invalid event at line 2
CORRUPT line 2: b'{"blob_ref":null,"event_id":"event-000002","event_type":"ste'
```

The append did not land, and could not: the store could no longer read
the history it was appending to.

**The merge, isolated.** The same file after the fragment and the next
append:

```
line 1: OK len=361
line 2: CORRUPT len=722   <- two events merged into one line
```

## 3. What this slice adds

**The tail is classified, not guessed at.** An append writes one whole
line terminated by a newline, so the file's own termination is the
evidence: a final line with **no** terminating newline is the remains of
a write that did not finish. Only the last line can be such a remains;
anything else is corruption and still fails closed.

That final line is then classified further, because it is one of two
things and they need **opposite** repairs:

| The final line | What it is | The repair |
|---|---|---|
| does not parse | a **fragment** — the write did not finish | **DROP** it: it is not an event |
| parses | a **whole event that lost its newline** | **KEEP** it and restore the terminator |

The second row was not in the first design, and the mutant harness
found it: the first implementation dropped *any* unterminated tail, and
a whole event that had merely lost its newline was then appended on top
of — merged with — the next event, producing a file with one corrupt
line and one lost event. The two cases are now told apart by parsing,
and each has its own tooth.

**The read skips the tail; the append repairs it.** The reader is
lock-free by design, so it reports the tail as absent rather than as
corruption. The **append** holds the lock, so nothing is in flight and
the tail cannot grow — it repairs the tail before writing, and the
repair always leaves the file ending in a newline, which is what lets
the next read tell a torn tail from corruption at all.

The repair mirrors `ledger_concurrency.ConcurrentLedger` in the
agent-runtime component, which already skips a torn tail on read and
repairs it on the next append. This slice brings the same rule to the
durable-run store, which did not have it.

**What the repair does NOT tolerate.** The tolerance is for the *tail*,
not for the file. A corrupt line before the tail still fails closed, a
blank line still fails closed, and corruption in an *unterminated* file
still fails closed — the tail is not a blanket excuse.

## 4. Teeth

`components/northstar-durable-run/tests/test_event_store_torn_tail.py`,
**13 tests**.

**RED before the fix.** The same test file against the pre-fix module
(`git show HEAD:.../event_store.py`, in a scratch tree): **2 failures and
7 errors**. The core read tooth fails with the false corruption report:

```
AssertionError: 2 != 3
```

and the repair teeth fail with the merge.

**GREEN after the fix**: 13/13, and the component suite is 260/260.

The teeth are:

- `test_a_reader_skips_a_torn_tail_instead_of_calling_it_corruption` — the
  core tooth: the read must **succeed** and report the whole events so
  far, not raise.
- `test_a_reader_never_blocks_on_the_writer` — the read is lock-free; it
  must not wait for the writer. (This is *why* a reader can see a torn
  tail, so it is worth pinning.)
- `test_the_next_append_repairs_a_torn_tail_instead_of_merging` — the core
  repair tooth: the append must land clean, every line on disk a whole
  event.
- `test_the_repair_keeps_the_whole_events` — the repair drops the
  fragment, never a whole event.
- `test_a_whole_event_that_lost_its_newline_is_KEPT_by_the_repair` — the
  opposite repair: a whole event that merely lost its terminator is kept
  with its newline restored, not dropped and not merged.
- `test_a_whole_event_that_lost_its_newline_is_not_a_torn_tail` — the
  reader reports it as the event it is.
- `test_next_sequence_survives_a_torn_tail` — the next sequence counts
  the whole events, not the fragment.
- `test_append_next_also_repairs_a_torn_tail` — the derived-sequence path
  repairs too, not just `append_event`.
- `test_the_fragment_is_truncated_and_the_file_is_terminated` — the file
  ends with a newline, and holds exactly the two whole events.
- `test_corruption_before_the_last_line_still_fails_closed` /
  `test_corruption_before_an_unterminated_tail_still_fails_closed` /
  `test_a_blank_line_still_fails_closed` — real corruption still fails
  closed.
- `test_a_reader_racing_a_writer_never_reports_corruption` — the race
  itself, run for a bounded time: every read must succeed, and the
  history the writer left behind must have contiguous sequences.

### Mutants

Ten mutants, each required to make a **named** test go RED, each reverted
afterwards, with the fixed file restored byte-for-byte (sha256-compared):

| Mutant | Killed by |
|---|---|
| T1 — torn tail not tolerated on read | `test_a_reader_skips_a_torn_tail_instead_of_calling_it_corruption` |
| T2 — torn tail not repaired on append | `test_the_next_append_repairs_a_torn_tail_instead_of_merging` |
| T3 — repair drops the whole events too | `test_the_repair_keeps_the_whole_events` |
| T4 — corruption before the tail tolerated too | `test_corruption_before_the_last_line_still_fails_closed` |
| T5 — blank line no longer refused | `test_a_blank_line_still_fails_closed` |
| T6 — whole unterminated event discarded | `test_a_whole_event_that_lost_its_newline_is_not_a_torn_tail` |
| T7 — repair forgets to terminate the file | `test_the_fragment_is_truncated_and_the_file_is_terminated` |
| T8 — `append_next` does not repair | `test_append_next_also_repairs_a_torn_tail` |
| T9 — repair drops a whole unterminated event | `test_a_whole_event_that_lost_its_newline_is_KEPT_by_the_repair` |
| T10 — corruption in an unterminated file tolerated | `test_corruption_before_an_unterminated_tail_still_fails_closed` |

**10/10 killed, 0 survivors.**

Two of these teeth did not exist when the mutants were first written, and
the survivors found them:

- **T6/T9** exposed that the first implementation dropped *any*
  unterminated tail — including a whole event that had merely lost its
  newline. That was a real bug, not a missing test: the next append
  merged with that event and the file ended with one corrupt line.
- **T10** exposed that the first corruption test only covered a
  *terminated* file, so a mutation that tolerated corruption in an
  unterminated file survived. The test fixture was wrong (it captured
  the raw bytes before adding the fragment, so the file was terminated
  after all); the test now asserts the fixture is unterminated.

## 5. Counts

| Run | Before | After |
|---|---|---|
| `components/northstar-durable-run` suite | 247 tests, OK | **260 tests, OK** (247 + 13 new) |
| `tests/test_event_store_torn_tail.py` | — | 13 tests, OK |
| Reader racing a writer, five trials | 8 failures / 13,502 reads | **0 failures / 13,507 reads** |
| `docs/api/northstar-durable-run.md` | unchanged | unchanged (the new helpers are private) |

## 6. What this slice did NOT do

- **The step-after-terminal hole is still open.** A step may still land
  after its run reached a terminal status: measured through the real
  runner, a `run.cancelled` at sequence 5 followed by `step.finished` at
  sequence 6, with the projection reporting `cancelled` alongside a
  `finished` step. This is a **semantic** gap — it needs a contract
  decision about which status gates a step — and it is a different
  defect from the corruption closed here. **Recorded, not fixed.**
- **The `run.created` event is still not required to be first.** A
  history whose first event is `run.started` is accepted, and its derived
  status is `running`. The check in `_apply_event` only fires when a
  `run.created` *is* present and late. Measured: it is **not reachable
  through the runner** — `execute()` always writes `run.created` first.
  **Recorded, not fixed.**
- **The `docs/gap-design-review.md` Gap 1 design is still open**, so
  Slice 1 of `docs/os-implementation-plan.md` (the greenfield
  `agent_process.py` process ledger) remains **blocked** and was NOT
  started.
- **The repair is not a general log-repair facility.** It handles the
  one case the store can actually produce: an unterminated tail. A
  history that is damaged anywhere else still fails closed, deliberately.
- **A torn tail is still possible between the repair and the write.**
  The repair and the append happen under the same lock, so no other
  writer can interleave; a *reader* can still observe the window
  between them, and it sees a history whose last line is unterminated —
  which it now skips rather than calls corruption.
