# Task 40 Report: Structured contention error and safe recovery (t34 controller)

Verdict: **TASK40_PASS, subject to two user decisions** (D1 and D2 below). Scope: `os/scripts/t34/t34.py` and its controller CLI, plus the tests. No G2/G3 PASS. Q4 DO-NOT-ADMIT unchanged. Task 35 B1 not closed. No commit, push, or PR.

## 1. Error mapping table

| Condition | Result returned | Evidence fields | Retry? |
|---|---|---|---|
| Lock contention, confirmed no commit (`SQLITE_BUSY`/`SQLITE_LOCKED` at BEGIN, or at a statement/COMMIT with the transaction still open after ROLLBACK) | `Reject RESOURCE_BUSY` | `confirmed=NOT_COMMITTED`, `attempts`, `stage`, `sqlite_errorname` | Yes, bounded: 3 attempts total (1 + 2 retries). Each retry re-runs fence, warrant, and effect checks in a fresh transaction |
| Warrant already consumed (duplicate consumption) | `Reject WARRANT_ALREADY_CONSUMED` (class **CONSUME_CONFLICT**, see D1) | none beyond the code | No |
| Epoch (controller generation) invalid | `Reject FENCED` | — | No (stale controller) |
| Generation / resource high-water invalid | `Reject RESOURCE_STALE_TOKEN` (existing path; the effect is recorded `ABORTED` atomically) | effect state | No |
| Warrant generation mismatch | `Reject WARRANT_STALE_GEN` | — | No |
| Confirmed rollback, non-contention SQLite error | `Reject TRANSACTION_ABORTED` | `confirmed=ROLLED_BACK`, `attempts=1`, `stage` | **No** |
| COMMIT raised and SQLite ended the transaction (commit outcome unconfirmed) | `Reject UNKNOWN` | `confirmed=NOT_CONFIRMED`, `reconcile_required=True`, `stage=COMMIT` | **No automatic retry.** Use `reconcile` first |
| Send-side error after SENT (resource outcome not confirmed) | `Reject UNKNOWN` (effect set to UNKNOWN, never resent) | `stage=RESOURCE_APPLY`, `resource_error` | No |
| Rollback impossible, or transaction still open after rollback | `Reject AUTHORITY_UNAVAILABLE` (fail closed) | `stage` | No |
| Reconcile cannot open or read the store, or the state is inconsistent | `Reject AUTHORITY_UNAVAILABLE` | `stage` | No |
| Exception raised by code (not SQLite) inside the transaction | re-raised **unchanged**, after rollback | original exception | No |

Classification rules (`t34.py`):
- `is_contention()` returns true only for SQLite primary codes 5 (BUSY) and 6 (LOCKED). It uses the message text only when the driver exposes no error code. Other `OperationalError`s are never retryable.
- The `Reject` class gained an optional `detail` dict. Existing callers and tests that compare only `{"reject": code}` are unaffected, because the CLI adds `detail` only when it is non-empty.
- Ordering rule: the commit state is decided from `connection.in_transaction`, never from the error text.

## 2. Answers to the required questions

**(1) How is "confirmed not committed" for RESOURCE_BUSY proven, or downgraded?**

It is proven by two observed facts, not by the error text.
- BEGIN `SQLITE_BUSY`: the transaction never started. `in_transaction` is False. Probe (b).
- Statement or COMMIT `SQLITE_BUSY`: SQLite leaves the transaction open. `in_transaction` is True. We then run ROLLBACK, after which `in_transaction` is False. The database file is byte-identical to its state before the transaction. Probe (a).

A COMMIT error with `in_transaction` False is **not** classified as busy. It is downgraded to UNKNOWN (the `_Unknown` path). This is the downgrade rule the spec requires. Probe (d) shows why: a COMMIT whose journal delete fails gives `SQLITE_IOERR_DELETE`, `in_transaction` False, and a file that has changed.

Caveat: the proof relies on the SQLite behaviour observed in the probe (a `BUSY` on COMMIT leaves the transaction active). This is an observed fact on this build, not a proof over every SQLite version. It is stated, not hidden.

**(2) How is T40-06 (uncertain commit outcome) simulated deterministically, and what is the simulation boundary?**

`CommitProxy` wraps the real connection. On the first `COMMIT`, it does one of two things, and then raises `sqlite3.OperationalError("disk I/O error")`:
- `lost_not_committed`: performs a **real** `ROLLBACK`, so `in_transaction` is False and the database is unchanged. The controller returns UNKNOWN. `reconcile()` reads the real database and returns NOT_COMMITTED.
- `lost_committed`: performs a **real** `COMMIT`, then raises. The controller returns UNKNOWN. `reconcile()` returns COMMITTED. A later duplicate attempt is refused (`WARRANT_ALREADY_CONSUMED` or `EFFECT_IN_PROGRESS`) with zero resource applies.

**Simulation boundary:** the proxy simulates only the client-visible *report* of the COMMIT. It does not fake SQLite's stored state, and it cannot make SQLite itself return an unknown outcome. The physical version (a real journal-delete failure) was probed in `probe40.py` case (d) and reproduces the same classification (`in_transaction` False), but it is not in the automated suite.

## 3. Minimal code diff

Full diff: `evidence/task40/t34.diff` (about 215 changed lines across `t34.py` and `controller_cli.py`). Summary:
- `Reject`: optional `detail`.
- New helpers: `is_contention`, `_err_detail`, `_TxnFault` and four subclasses, `_rollback_confirmed`.
- `Controller._txn(phase, body)`: the one transaction wrapper. It classifies every failure.
- `Controller._with_retry(phase, body, retries=2, on_retry)`: retries contention only, bounded.
- `_advance_to_sent`, `_finish`, `run`: now go through `_txn` / `_with_retry`. `run` re-runs fence, warrant, and effect checks on every attempt. Behaviour on success is unchanged.
- `_send`: a `sqlite3.Error` from the resource becomes effect UNKNOWN plus `Reject UNKNOWN`. Before, it escaped uncaught. The `RESOURCE_STALE_TOKEN` path is unchanged.
- `reconcile(store, wid, eid)`: new read-only function.
- `controller_cli.py`: `reconcile` command, and `detail` emitted when non-empty.
- Unchanged: `test_t34.py` (hash `61971535…`). `recover`, `resolve_absent`, `takeover`, and `issue` keep their original code (see limits).

`t34.py` sha256 is now `0efdbe77…` (was `c3f8c2b2…`, the Task 39 original). The M9 anchor (`c.execute("BEGIN IMMEDIATE")`) still matches exactly once.

## 4. Test evidence

New tests: `os/scripts/t34/test_t40.py`, 11 tests, all passing (`test-t40.json`, `test-t40-stdout.txt`).

| Acceptance | Test | Result |
|---|---|---|
| T40-01 deterministic contention → structured, no traceback | `T40_01` | PASS: `RESOURCE_BUSY`, `NOT_COMMITTED`, `SQLITE_BUSY`, 3 attempts, state `ISSUED`/none, no send |
| T40-02 retry after release re-validates | `T40_02` (success path) | PASS: DONE once, applied 1 |
| T40-03 revocation during retry rejects stale | `T40_02` (revoke path) | PASS: `FENCED`, no consume, no effect, applied 0 |
| T40-04 duplicate consumption → CONSUME_CONFLICT | `T40_03` | PASS with D1: code `WARRANT_ALREADY_CONSUMED`, no retry |
| T40-05 pre-commit exception leaves no partial mutation | `T40_04` | PASS: `RuntimeError` propagates, warrant rolled back to `ISSUED`, no effect row |
| T40-06 uncertain commit → UNKNOWN, no duplicate | `T40_06` (x2) | PASS: UNKNOWN, reconcile returns NOT_COMMITTED / COMMITTED, no duplicate |
| T40-07 sustained contention bounded | `T40_07` | PASS: 3 attempts, retry callbacks `[1, 2]` |
| T40-08 non-contention not retryable | `T40_08` (x2) | PASS: classifier table, `TRANSACTION_ABORTED`, attempts 1, no retry |
| T40 AUTHORITY_UNAVAILABLE (fail closed) | `T40_05` | PASS for reconcile inconsistency only (see limits) |
| T40-09 M9 regression 30/30 | `test_t39.py::T39_04` (30 internal runs) | PASS 30/30 after D2 (see below) |
| T40-10 workspace 519, differential 24/24 | see below | PASS |

Combined suite: `pytest scripts/t34 scripts/t39` gives **33 passed** (16 T34, 6 T39, 11 T40). Log: `pytest-t34-t39-t40.txt`.

M9 mutant check (`make_m9.py` to `/var/tmp/t40x/m9`): `T39_05` still fails its two holder-commit tests on the mutant. The safety test still passes, which matches the Task 39 baseline pattern. Detection is preserved.

Workspace and gates:
- `cargo test --workspace --offline --locked -j 1`, 3 runs: 519 passed / 0 failed / 0 ignored each run (`workspace-test-run{1,2,3}.txt`).
- `cargo check --workspace`: rc 0, 0 warnings (`cargo-check.txt`).
- `cargo fmt --all -- --check`: rc 0 (`fmt-check.txt`). Needed `--config-path` to an empty file, because `~/.config/rustfmt` is not a directory in this sandbox. No Rust source changed.
- `cargo clippy --workspace --all-targets -- -D warnings`: rc 0 (`clippy.txt`). Needed `LD_LIBRARY_PATH` pointing at the rustc lib directory. The result is a cached replay of an earlier clean lint (0.31 s), which is valid because no Rust source changed.
- Differential `scripts/g3g2/diff_g3_g2.py`: 24 agree, 0 disagree, rc 0 (`differential-stdout.txt`).

## 5. Decisions and changes the user must review

- **D1, duplicate-consumption name.** The spec asks for `CONSUME_CONFLICT`. The code string `WARRANT_ALREADY_CONSUMED` is referenced by the frozen G2 model and evidence, and by the G3/G2 differential. You also said not to freeze or change the G2 enumeration. So I kept the string and classified it as CONSUME_CONFLICT in this report. To rename it, the G2 model, the differential, and the T34_01 expectation would all need a deliberate change. Please decide.
- **D2, Task 39 test label change.** The competitor's contention is now the structured `REJECT:RESOURCE_BUSY`, not an uncaught `SQLITE_ERROR`. That is the intended Task 40 behaviour. I changed the T39_04 predicate in `test_t39.py` to match it. The competitor is still refused before any read, the holder still commits, and applied stays 1. The older Task 39 evidence JSON still records the old label. This is a Task 39 test edit and should be acknowledged.

## 6. Limits (stated, not hidden)

- Resource-side contention (`Resource.apply`) is conservatively mapped to UNKNOWN and is **not** retried. The effect is not resent.
- `recover`, `resolve_absent`, `takeover`, `issue`, and `status` still raise raw `sqlite3` errors. The global exception refactor is out of scope.
- Non-`OperationalError` SQLite errors (for example `IntegrityError`) are not converted. They propagate with the original evidence and are not retried. The CLI would still show a traceback for them.
- Production busy timeout is unchanged: `_conn` uses `timeout=60`. Each contention attempt can block up to 60 s before RESOURCE_BUSY. Worst case about 3 minutes. The tests use a zero-timeout connection to stay deterministic.
- Retries have no backoff. This keeps the tests free of sleeps, and the attempt count is fixed at 3.
- AUTHORITY_UNAVAILABLE is exercised only through `reconcile`. The rollback-failure branch in `_txn` is in the code but not tested.
- Task 40's `_txn`/`_with_retry` covers the consume, advance, and finish phases of `run`. It does not cover the resource-side transaction.

## 7. Files

- `os/scripts/t34/t34.py`, `os/scripts/t34/controller_cli.py` (changed), `os/scripts/t34/test_t40.py` (new), `os/scripts/t39/test_t39.py` (T39_04 predicate, D2).
- `os/evidence/task40/`: this report, `t34.diff`, `probe40.py`, `test-t40.json`, `test-t40-stdout.txt`, `pytest-t34-t39-t40.txt`, `workspace-test-run{1,2,3}.txt`, `fmt-check.txt`, `clippy.txt`, `cargo-check.txt`, `differential-stdout.txt`, `source-sha256.txt`.
- Git: HEAD `933cb078…` and cached-diff hash `8364fa27…` unchanged. Nothing staged, committed, pushed, or PR'd.
