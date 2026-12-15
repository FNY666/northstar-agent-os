# Northstar Durable Run Slice

This component is a local, standard-library prototype for the durable-run
mechanisms required by a governed Agent Runtime. It is deliberately narrow:
it proves contracts, event history, checkpoints, leases, per-call action gates,
independent postcondition verification, and minimal trace metrics on a local
fixture.

## Concepts, guides and API reference

- Concepts: [audit trail: sessions and durable history](../../docs/concepts/audit-trail.md) ·
  [governance and the permission gate](../../docs/concepts/governance.md)
- Guides: [packaging and CI](../../docs/guides/packaging-and-ci.md)
- API reference: [generated from docstrings](../../docs/api/northstar-durable-run.md)

## Install (pip)

```sh
pip install ../northstar-run-contract ../northstar-host ../northstar-run-evidence
pip install .  # resolves the declared dependencies once published
```

The wheel installs the slice modules as top-level modules: contracts and
history (`durable_contract`, `event_store`, `event_migration`,
`durable_audit`, `runner`, `verifier`, `trace_metrics`, `evaluation`,
`kernel_journal`, `runtime_journal`), authorization and effects
(`action_gateway`, `governed_dispatch`, `tool_ledger`, `tool_allowlist`,
`tool_receipt`, `receipt_gate`, `timelock`), durable waits (`durable_wait`),
the agent loop (`agent_loop`, `agent_entry`, `agent_driver`), planners and
workspace tools, and the benchmark/replay helpers. The version
(`0.1.0.dev0`, unreleased) is declared in `pyproject.toml`.

## Boundaries

The component separates these stages:

```text
Run/Step contract
  → append-only event history
  → lease and runner lifecycle
  → per-call authorization/approval
  → bounded local step execution
  → independent postcondition verification
  → final receipt and trace metrics
```

The model is not an authority. A model-produced ToolCall is only a proposal;
`ActionGateway` requires a verified authorization grant and, for high-risk
tools, a matching human approval before invoking a registered executor. Tool
output cannot alter the registry, grant, or scope.

`EventStore` treats the JSONL history as the source of truth. Checkpoints carry
a state digest and sequence and are accepted only when they match the current
history. `DurableRunner` uses an owner-bound expiring lease with fencing
tokens, plus stable action keys, so a resumed fixture can avoid repeating an
idempotent side effect.
An expired lease is reclaimable by a new owner (crash recovery); an active
lease held by someone else still refuses. Every successful acquire starts a
new fencing epoch with a monotonically increasing token, and every heartbeat
and event append must present the current token: a holder whose lease was
taken over gets its writes refused (`FencingError`) instead of interleaving a
dead epoch's events with the new holder's stream, and the takeover is recorded
as a state-neutral `run.fenced` marker by the new holder. `DurableRunner`
accepts an optional `clock` (epoch seconds) to heartbeat the lease before
each step, and an optional `heartbeat_interval_seconds` (shorter than the
TTL, requires the clock) to renew the lease from a background thread *while*
a single step action executes — without it, a run that outlasts the TTL loses
its lease mid-execution, and a stolen lease raises instead of executing steps
unowned.

### Hash-linked execution evidence

Evidence mirroring is opt-in. Construct a dedicated `EvidenceStore` for the
run and bind the sink to the same EventStore blob area:
`DurableEvidenceSink(evidence_store, artifact_store=event_store.blob_store)`;
pass it as `DurableRunner(..., evidence_sink=sink)`. The runner mirrors every
validated event, including the canonical audit projection, into a hash-linked
entry. With the sink enabled, all event payloads (including small ones) and
canonical evidence-subject snapshots are stored in EventStore's
content-addressed blob area; the evidence entry carries typed digest
references instead of duplicate plaintext payloads. A new runner reconciles
any events left in EventStore after a crash before the evidence append; retries
are keyed by durable event sequence and are idempotent. The two local files are
not a single cross-file transaction, so recovery requires retaining both the
event store/blobs and the evidence ledger. Use a production `SealSigner` backed
by trusted key infrastructure; `HmacTestSigner` is test-only.
Payload and subject blobs are stored as plaintext (the blob files are
content-addressed, not encrypted). Enable this only where the local storage
access policy is appropriate; redact or sanitize secrets before they enter the
run payloads if they must not be persisted.

### Supervisor pattern: orchestrator-held liveness

The Diagrid pattern, single-host: a `RunSupervisor` (not the worker) acquires
the execution lease and heartbeats it while the worker is alive. The worker
adopts the lease via `DurableRunner(adopt_lease=(owner_id, token))` — it
fence-checks before each step instead of heartbeating, and it never releases.
If the worker dies, the supervisor stops heartbeating, the lease expires on
its own, and a healthy worker reclaims the expired lease (new fencing epoch,
`run.fenced` marker) and resumes from the `EventStore`: finished steps are
skipped, a step that was started but never finished is re-run under the same
action key. `RunSupervisor.supervise(owner_id, now, spawn_worker)` runs one
cycle — acquire, heartbeat in a background thread, watch the spawned process —
and reports `"completed"` or `"worker-died"`. The lease is a local file, so
supervision is single-host by design.

### Durable waits: wake-ups are not authorization

`WaitLedger` (`durable_wait.py`) is a single-host, append-only JSONL control
plane for waits that must outlive a worker: an approval webhook, a human
reply, a child run, or a wall-clock deadline. The API is `create_wait`,
`wait_for_signal`, `sleep_until`, `signal`, `cancel`, `cancel_run`, `poll`,
`expire`, `list_active`, `reconcile`, `health`, `recover`, `continue_as_new`
and `continued_to`. A wait identity is
`sha256(run_id, step_id, kind, signal_name, deadline_at)` for generation 0;
an optional non-zero `generation` adds a distinct identity suffix. Generation
0 keeps the original bytes so records written before the field existed remain
valid. Duplicate creates are idempotent, a second active wait for the same
step conflicts even across generations, and a duplicate signal is idempotent
only with the same payload digest. The ledger does not schedule anything: a
caller or supervisor looks again after the deadline or when a signal arrives.
`cancel_run` sweeps every active wait for one run under a single lock; due
waits become `timed_out`, the rest become `cancelled`, and a second sweep
returns an empty list.

`signal(..., deadline_at=..., create_if_missing=True)` is the
signal-with-start form. If no wait exists, the ledger first records an
empty-payload waiting wait with the same identity a later `wait_for_signal`
would use, then resolves it with the signal. An approval webhook that arrives
before a waiter creates its wait is therefore observed as `signalled`, not
lost. The `AgentLoop` approval path is narrower: it still requires a
`waiting` wait at creation and treats an already-signalled wait as
`approval_wait_already_resolved`. It uses generations to keep rounds
separate, but does not yet adopt a signal that arrived before the current
round created its wait. `deadline_at` participates in the
identity and must match both the waiter and any active wait; a signalled
signal-with-start wait with a different deadline is rejected instead of
starting a second, unsignalled wait. The signal remains a wake-up, never an
authorization.

`generation` is the explicit multi-round identity. `create_wait`,
`wait_for_signal`, `sleep_until`, `signal`, `cancel`, `poll` and `reconcile`
accept it; `signal`, `cancel`, `poll` and `reconcile` target exactly one
generation, while `list_active` and `cancel_run` cover every generation of a
run. A first approval wait can use generation 0 and a later round generation
1, so the second wait has its own identity instead of colliding with the
already-signalled first wait. `AgentLoop(..., max_approval_rounds=N)` binds
each durable wait to the number of prior waits for that step and defaults to
`N=1`; an explicit higher value enables multiple rounds. When the action
still needs a decision after the last permitted round, the loop writes
`approval_rounds_exhausted` before creating another wait. Each round still
requires a fresh gateway validation; a signal never becomes an approval token.

Every append is bound by a sealed `waits.head`
(`northstar.durable-wait-head.v1`) carrying the committed byte count, record
count and SHA-256. A syntactically valid JSONL prefix without that exact head
is never accepted as history. A `WaitCommitUncertain` means the append may
have reached storage without publishing its head. The writer rolls back to the
previous committed prefix when it can prove no head was published; otherwise
the host must call `recover()`, then `reconcile()`, before retrying. `recover`
only truncates bytes beyond the committed head or removes an empty ledger. It
refuses to guess about a non-empty ledger without a head unless the caller
explicitly passes `allow_uncommitted_reset=True` after confirming the first
append failed. A corrupt or mismatched head is never repaired automatically.
Reads never repair the commit protocol. `poll` may append a normal
timeout transition when a deadline elapses; `reconcile` and
`list_active` do not transition state. None of them truncates bytes,
removes a ledger, or publishes a head.

`health()` is the read-only supervisor diagnostic for that boundary. It
reports `empty`, `ok`, `uncommitted_tail` or `uncommitted_history`, together
with the ledger and committed byte counts, committed record count, current
active-wait count and uncommitted suffix size. It never appends, truncates,
removes a ledger or publishes a head, and it refuses to classify a corrupt
or mismatched head as healthy. An `uncommitted_history` result is a warning,
not permission to reset: the caller still needs independent evidence before
calling `recover(allow_uncommitted_reset=True)`.

`budget()` turns the same committed boundary into a continuation signal. It
reports committed records/bytes, remaining capacity, active waits, and two
ratios: `warning` at 20% of either hard ceiling and
`continue_as_new_suggested` at 80%. `at_limit` is true when either writer
ceiling is exhausted. Like `health()`, it never appends, truncates or
repairs; an uncommitted tail is reported separately and blocks the
continue-as-new suggestion. `continued_to` is the destination path once a
rollover has committed, and a continued ledger no longer suggests another
rollover. The budget does not perform that rollover.

`continue_as_new(destination, now, reason="", carry_active=False)` is the
explicit rollover slice. It requires a non-empty committed source with no
uncommitted tail and creates a new 0700 destination with a
`continuation.json` manifest (`northstar.durable-wait-continuation.v2`; the
reader still accepts a v1 marker with no carried waits), then
writes a `waits.continued` marker in the source. The marker binds the source
head digest, record/byte counts, destination, manifest digest and the carried
wait ids/destination head. Once that marker is published (even if the
following directory fsync reports an uncertain result), every mutating source
operation raises `WaitLedgerContinued`; `health()`, `budget()` and
`continued_to()` stay readable, and `continued_to()` checks the marker
against the source head and carried records.

By default the source must have no `waiting` waits. `carry_active=True`
instead copies up to `MAX_CARRIED_WAITS` (64) latest `waiting` and
`signalled` records into the destination, preserving wait id, generation,
deadline, source and payload. A signalled record is seeded with its preceding
`waiting` record, so the destination can rebuild the same observation;
`timed_out` and `cancelled` history is intentionally dropped. The source lock
is held across the snapshot and marker commit, so a concurrent signal either
completes before the snapshot or sees `WaitLedgerContinued` with the
destination path and can retry against the new ledger. This carries one
observation per wait, not a multi-signal queue; duplicate signals still follow
the ordinary idempotency/conflict rules.

The destination is a fresh `WaitLedger`, empty by default or seeded with the
carried records, and can accept new waits immediately. The manifest and marker
are separate fsync/rename commits, not one cross-directory transaction: a
crash before the marker leaves the source authoritative and the destination
an orphan; a crash after the marker leaves the destination authoritative.
Callers must inspect `continued_to()` after an uncertain failure rather than
blindly retrying into the same destination.

Storage is deliberately narrower than "a directory path": every ancestor must
be owned by root or the current user and must not be renameable by another
user (a group/world-writable parent needs the sticky bit, as in `/tmp`). The
final directory is 0700 and current-user owned; the ledger, head and lock are
0600 single-link regular files opened through pinned directory descriptors
with `O_NOFOLLOW`. An instance binds the final directory's `(st_dev, st_ino)`
and a random lock-file token, so a replacement between operations fails
closed even when the filesystem recycles the inode. This is a local,
trusted-filesystem boundary: it does not identify NFS/CIFS/FUSE, and a
same-UID process that continuously rewrites a private directory is outside
the threat model. Keep the ledger root outside the agent workspace.

`WaitRef` (`northstar.durable-wait-ref.v1`) is the journal-facing identity of
one wait: run, step, wait id, generation, kind, signal name, deadline,
`deadline_digest`, and the runtime turn/attempt. It deliberately does not copy
the mutable status or payload; recovery must call `reconcile()` and compare the
returned decision. `preview_wait()` derives the reference without writing, and
`reference()` reads the latest persisted wait without transitioning it.

`WaitJournalBridge` (`wait_journal.py`) makes the ordering explicit. It first
appends `step.waiting` with the reference, then creates the matching ledger
wait. If the journal append fails, no wait is created. If wait creation fails
after the marker, the marker stays as evidence and a later resume fails closed
instead of redispatching the action; a provably uncertain append is recovered
and retried once with the same identity. `RuntimeJournal.wait_ref()` reads the
marker back, and `resume_wait()` reconciles the ledger read-only and rejects a
missing wait, a different step, generation, signal or deadline. A checkpoint
can carry the same reference, and `verify_checkpoint_binding(...,
expected_wait_ref=...)` rejects a mismatch. The bridge does not add a
dispatcher, lease protocol, cross-host fencing or exactly-once delivery.

`AgentLoop(..., wait_ledger=...)` writes `step.awaiting_approval` with a
`wait_signal_name` marker, then creates an empty-payload wait. On resume a
marker requires the ledger: `waiting` returns without invoking the action;
only `signalled` permits another call to the ordinary `ActionGateway`, which
must still validate the approval token, actor, input digest, policy revision
and expiry. The signal is a wake-up, not an authorization, and it is never
stored in or substituted for an approval token. A second
`ActionAwaitingApproval` after a signal uses generation 1 when
`max_approval_rounds` allows it; otherwise the loop terminates with
`approval_rounds_exhausted` before creating another wait. The default remains
one round so an indefinitely pending provider cannot keep a run waiting.

### Kernel run journal

`kernel_journal.py` is the bridge from a kernel-managed agent run to this
component. A kernel process is represented as one durable run:

```text
KernelRunJournal.open()
  → run.created (once)
  → run.started (kernel pid)
  → run.finished | run.failed
  → lease released
```

The journal holds a `LeaseManager` lease while the kernel process is alive,
heartbeats it in a background thread, and fence-checks every append. A
terminal history is returned without re-execution, which makes a repeated
`--kernel-durable-dir` + `--run-id` submission idempotent. Each run is stored
under `DIR/<run_id>/`, so one durable root can host independent runs without
mixing their `events.jsonl` streams. An unfinished history is marked `run.failed` with reason `lost` only after the previous
lease has expired; an active lease is refused. The kernel process itself is
still owned by `northstar-kernel`; this module records facts, it does not
schedule or sandbox anything.

The runtime adapter is in `components/northstar-agent-runtime/kernel_run.py`
(`--kernel-durable-dir`). The journal directory must be outside the workspace
so the guest cannot alter its own evidence.

### Tool-effect ledger: three-state reconcile

`ToolEffectLedger` (`tool_ledger.py`) records every tool effect as
`tool.started` / `tool.completed` / `tool.failed` — first-class, state-neutral
events in the `EventStore` (the ledger is the ordering authority) — plus a
best-effort result cache in a `<events>.ledger.json` sidecar (atomic
temp+fsync+rename; results over `MAX_INLINE_RESULT_BYTES` are digest-only).
`DurableRunner.run_tool(step_id, tool_call_id, fn, now, receiver=...)`
reconciles before executing: `completed` replays the cached result with zero
re-execution; `started`-without-`completed` queries the receiver's dedup store
under the same idempotency key — hit: adopt as completed without re-executing;
miss: re-issue under the same key; no receiver: fail closed, never re-run the
raw effect and risk double-apply; `failed`/never: fresh attempt. `fn` receives
the attempt's idempotency key and must route the raw effect through
`receiver.execute(key, ...)` — that is what makes a re-issue a no-op.

Exactly-once, stated honestly: the ledger gives at-most-once replay from its
own records and at-least-once effect application; end-to-end exactly-once
holds **iff the receiver deduplicates on the idempotency key**.
`InMemoryDedupReceiver` is single-process/tests only — a production receiver
must be durable (database, Redis, a file).

### Runtime step journal

`runtime_journal.py` is the host-side writer the agent runtime injects through
its `StepJournal` protocol. One `RuntimeJournal` owns `DIR/<run_id>/` and holds
a `LeaseManager` lease while the run is alive; it writes run/turn/tool events,
heartbeats the lease, and fence-checks every append. `RuntimeJournal.for_runtime()`
is the fresh-run entry point used by `northstar-agent-runtime run --durable-dir`.

Tool effects use the ledger's two-phase API rather than `run_tool()`:

```text
tool_planned (step.planned)
  → tool_authorized (step.started)
  → begin_effect (tool.started)
  → handler
  → complete_effect (cache, then tool.completed, then step.finished)
     or fail_effect (tool.failed, then step.failed)
```

The runtime writes the session tool result before the journal completion, so
`tool.started` plus a transcript result can be adopted after a crash.
`complete_effect()` checks the caller's digest, persists the result cache, then
appends `tool.completed`; `fail_effect()` never caches a result. A journal
append failure before a handler runs aborts the batch instead of executing an
unrecorded effect. `RuntimeJournal.binding()` exposes the checkpoint-facing
head plus bounded `completed_tools`/`ambiguous_tools` summaries.

`turn_waiting(..., wait_ref=...)` stores a validated `WaitRef` in the
`step.waiting` payload and rejects a reference whose run, turn or attempt does
not match the event. `wait_ref(turn, attempt)` reads it back; retry waits that
do not carry a reference remain valid and are ignored by the lookup.
`checkpoint_created(..., wait_ref=...)` records the same reference, and
`verify_checkpoint_binding()` can require an expected reference when a fork or
resume opens the parent journal. This is a binding to the wait identity, not a
claim that the wait is authorized to execute.

### Crash benchmark

`tests/test_crash_benchmark.py` pins a scripted baseline (3 steps × 2 ledger
tool calls + per-step checkpoints, fixed logical timestamps). For each of the
26 instrumented sites (4 per tool call: before/after `tool.started` and
`tool.completed`, plus before/after checkpoint) one subtest kills the run with
`SimulatedCrash` — the `kill -9` stand-in, a `BaseException` that writes
nothing, exactly like `SIGKILL` — then resumes with a fresh runner and
asserts byte-identical outputs (canonical JSON), zero re-runs of completed
tool calls (every raw effect ran exactly once), and exactly one `run.finished`.
`tests/test_supervisor.py` adds the real thing: a forked worker is killed with
`SIGKILL` mid-step and a healthy process takes over without re-running
finished steps.

The suite measures two receiver models. With a *surviving* dedup store (the
default sweep), in-flight tool calls are adopted and nothing re-executes.
With a *non-surviving* (in-memory) receiver — the honest model for a real
`kill -9`, since `InMemoryDedupReceiver` is documented as
single-process/tests-only — the benchmark reports the **in-flight
re-execution rate**: tool calls whose raw effect executed before the crash
but never completed must re-execute on resume ("ran but unrecorded" is
indistinguishable from "never ran"). Per site the rate is exact: 1 of 6
calls re-executes at `before-tool-completed` sites, 0 elsewhere; 6 duplicate
executions across the 26-site sweep (6/156 slots = 3.85%). Completed tool
calls never re-execute under either model. Three representative sites are
additionally covered by real forked-child `SIGKILL` tests
(`CrashRealKillTests`), proving the simulated conclusions hold under a true
kill -9.

Comparison with DCP-2.0 (sdageltc/agent-durability-bench, physical OS
SIGKILL fault injection, 250-fault matrix, live leaderboard): our assertions
map to its three leaderboard dimensions — recovery success rate (every
crash site resumes to `finished`), zero duplicate side effects (completed
calls never re-execute; in-flight re-execution measured, not hidden), and
output consistency (byte-identical canonical JSON). DCP-2.0 independently
reports the same methodology finding (in-flight steps necessarily
re-execute, ~1.4–2.8% token waste). Honest scope: this is the single-host
offline version — no cross-engine leaderboard, no 250-fault matrix — and
DCP-2.0's published numbers (Temporal 99.2% et al.) are author self-reported,
not independently reproduced.

### Claim-check: large payloads live in the blob area

Payloads at or above 64 KiB (`blob_store.CLAIM_CHECK_THRESHOLD_BYTES`) never
go inline into the JSONL history or the ledger sidecar. `runner._append`
diverts them into a content-addressed `<events>.blobs/` directory next to the
event file — one file per `sha256` digest, written atomically
(temp + fsync + rename) — and the event carries only the `blob_ref`. The
ledger sidecar does the same for large tool results: `replay_result` fetches
the bytes on demand. `EventStore.read_blob(event)` is the fold-time accessor;
a missing or corrupt blob raises `ValueError` naming the event and the ref
instead of silently returning nothing. The blob area is never garbage
collected: history is append-only, so a blob referenced by any event must
stay readable for the lifetime of the history file.

### Event schema migration

The event schema is versioned (`northstar.durable-event.v2`; v2 added the
optional `blob_ref` field for claim-check). `event_migration.py` holds one
upcaster per revision; `EventContract.from_dict` migrates any stored dict to
the current revision before validation, so a v1 history file replays and
folds without being rewritten or rejected. Unknown revisions are fail-closed.
Rule, enforced by tests: any event field change ships a schema revision plus
an upcaster — no silent drift.

`verifier.py` does not trust a step's claimed output or a model's claimed
status. It checks the actual run state, private workspace, required file
 digests, and an observed test exit code. Only a `verified` result can produce
an `ok` receipt; missing observations produce `unknown` and failed checks
produce `failed`.

## Local example

The tests demonstrate a complete local flow:

```text
RunContract
  → EventStore + DurableRunner
  → ToolCall + ActionGateway
  → fixture workspace
  → independent verifier
  → durable receipt + trace span
```

Run the component tests from the repository root:

```sh
PYTHONPATH=components/northstar-durable-run \
  python3 -m unittest discover \
  -s components/northstar-durable-run/tests -p 'test_*.py' -v
```

## Deliberate ceiling

This is not a production scheduler, sandbox, VM, container runtime, browser
profile manager, distributed queue, or complete Agent OS. The first prototype
uses local JSONL and JSON files, caller-registered Python functions, and a
local test harness. It does not prove atomic claims across hosts,
network isolation, secret rotation, or production deployment safety.
Single-host crash + replay is covered: a real `SIGKILL` fault-injection test
proves takeover without re-running finished steps, and the crash benchmark
kills every instrumented site. Cross-host orchestration, native Linux
signal behavior beyond `SIGKILL`, and process isolation remain unproven.
The lease read-modify-write (`acquire`/`heartbeat`/`renew`/`release`) is
serialized with an `flock` on a `<lease>.lock` sidecar file that is never
renamed or deleted, so cooperating processes on the same POSIX host produce
exactly one claim winner and the fencing token increments exactly once per
acquire; a crashed holder's lock is released by the kernel, and writes still
go through temp-file + fsync + atomic rename, so no half-written lease is
left behind. Where `fcntl` is unavailable (non-POSIX) the claim degrades
honestly to thread-serial — `LeaseManager.cross_process_serialized` reports
the guarantee instead of pretending, and cross-process atomicity there is
unproven. The fencing tokens are enforced on every append and heartbeat,
but the token check and the following append are still a check-then-write,
not an atomic pair. Treat the lock as cooperative single-host arbitration
and the tokens as a single-writer discipline with loud detection, not as a
proven distributed lock.

Event history is exportable into the repository's canonical NDJSON audit feed
(`durable_audit.py`, envelope `audit.ndjson/1` from the run contract), so the
prototype's store can be shipped to a SIEM pipeline without changing format
later; see the [audit trail concept](../../docs/concepts/audit-trail.md).

Before any production integration, add native Linux/VM/container canaries,
crash and replay tests across process boundaries, durable queue semantics,
stronger filesystem and lease locking, cancellation propagation, tool-specific
postconditions, redacted audit export, and a fixed task-level benchmark. No
part of this component has been deployed to 103, 104, a dormitory host, or
production OpenBot.
