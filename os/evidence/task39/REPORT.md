# Task 39 Report: Task 34 M9 survivor, root cause and deterministic replay

**Verdict: MODEL_PASS** for the Task 34 model (`scripts/t34/t34.py`), scope limited to its single-controller, two-file, SQLite model. The root cause is identified, a deterministic counterexample detects M9 30/30 on the mutant and passes 30/30 on the original, and all regression gates pass. No real-implementation defect was found in `t34.py`, so no code was patched.

This verdict does not transfer the Task 38 result (30/30 on `rsv.py`) to Task 34. Each model is proven separately (see T39-07). Nothing here closes Task 35 B1, establishes G3, or admits any external effect. Q4 DO-NOT-ADMIT is unchanged. No G2 or G3 PASS is declared. No commit, push, or PR. Git baseline unchanged: HEAD `933cb078010d4c104171694741467ff3638f1c0a`, cached-diff SHA-256 `8364fa274ee836d1d3dbd834608a491a9c6f50b6fcb6058143b62bc3b92372f0`.

## Fixed versions (T39-01)

| Artifact | SHA-256 |
|---|---|
| `os/scripts/t34/t34.py` (original, not modified) | `c3f8c2b29c8de8cfa591579e970158a60a0a95898be986bb06a3c2e8503cfe95` |
| `os/scripts/t34/test_t34.py` (original, not modified) | `61971535de75fbf1d1ddaf098eefd7d6f62a95c69707d7f1620753b93f34e858` |
| M9 mutant `t34.py` (`scripts/t39/make_m9.py`) | `6a542c21d16df5a08352ed7d2863075392964a2ef84dbb9c801f1a5b8f79df0b` |

The mutant differs from the original on one line, the `_begin` body: `BEGIN IMMEDIATE` becomes `BEGIN DEFERRED`. The anchor matches once. The original file was never written.

## T39-01: reproduction of the original M9 with the original test

The original `T34_07` test (unchanged `test_t34.py`) was run 30 times per version, each as a fresh process (`repro_t34_07.py`):

| Version | Runs | Killed | Runs with `database is locked` | Evidence |
|---|---|---|---|---|
| Original `t34.py` | 30 | 0 | 0 | `repro-t34-07-original-30.json` |
| M9 mutant | 30 | 10 | 10 | `repro-t34-07-m9-mutant-30.json` |

Every kill is the same event: a controller process exits with an unhandled `sqlite3.OperationalError: database is locked`, rc=1, and the test's `returncode == 0` assertion fails. Earlier records disagree (a 2/11 kill rate in Task 37, and a "KILLED" entry in the Task 34 mutation file from a single run). The reproduction shows the survival is real and nondeterministic: about one run in three kills M9.

## T39-02: root-cause classification

Both halves below were checked, not assumed.

1. **Test interleaving problem (primary).** `T34_07` launches 8 OS processes and relies on natural overlap of their lock windows. Whether a reader's lock overlaps a writer's commit depends on process start skew, so the mutant's failure mode appears only sometimes (10/30 here). Nothing forces the interleaving.
2. **Assertion gap.** `T34_07` checks at most one success, applied ≤ 1, and no unhandled process exit. It does not check the property that `BEGIN IMMEDIATE` exists to provide: a transaction that takes the write lock first is not aborted by a concurrent transaction. The only thing the test can catch is an unhandled error, which is a symptom of the lock mode and not of the property.
3. **Equivalent mutant? No, for the holder property.** M9 violates holder-commit in 990 of 1,680 exhaustive three-actor interleavings, and in the fixed counterexample (T39-05).
4. **Equivalent mutant? Yes, for safety.** M9 has 0 safety violations (at most one success, applied ≤ 1) across all 1,680 interleavings. So M9 is not a double-execution defect. It changes which transaction wins and how the loser fails.
5. **Real implementation defect in `t34.py`? None found for M9.** The original passes holder-commit 30/30 and 1,680/1,680 for the holder property (zero violations). Mechanism (confirmed by `probe_mech.py`): under `DEFERRED`, a transaction that has read the store holds a SHARED lock until it ends. A holder that then writes and commits needs EXCLUSIVE, so it fails with `database is locked` while that reader is still open. Under `IMMEDIATE`, the holder owns RESERVED from `BEGIN`, and a competitor fails at `BEGIN` before it reads anything.

**Residual, not M9, not patched.** `run()` does not map `sqlite3.OperationalError` to a structured `Reject`. A contention loser therefore exits with a traceback (rc=1) instead of a structured code. The effect is fail-closed (the transaction rolls back and nothing is applied), but the error class is unstructured. With the production busy timeout of 60 s, this happens only if the lock is held for more than 60 s. It is listed as a residual; changing the error contract is outside this task's scope.

## T39-03: deterministic schedule

`schedule.py` runs real `t34.Controller.run()` calls on separate SQLite connections. Exactly one actor thread runs at a time; the others wait on an Event. Actors pause only at two named points inside `run()`: `after_reads` (after `_fence` and `_check_warrant`) and `after_write` (after `_consume`). These are subclass overrides; `t34.py` is not edited. The busy timeout is 0 in this harness, so no SQLite call waits. A watchdog Event timeout only turns a hang into a loud failure. The fixed schedule `X, Y, X, Y` produced one identical outcome across 30 runs (`T39_03`).

## T39-04: correct implementation, fixed schedule, 30/30

Holder X (W1) reads, competitor Y (W2) reads and is refused at `BEGIN`, then X writes and commits: `X = DONE`, `Y = SQLITE_ERROR "database is locked"` before any read. `applied = 1` in all 30 runs. (`T39_04`)

## T39-05: M9 counterexample detection

The same fixed schedule on the mutant gives `X = SQLITE_ERROR "database is locked"` (the holder's COMMIT fails because Y still holds SHARED), and `Y = DONE`. The holder committed in 0 of 30 runs. Exhaustive three-actor interleavings (3 actors × 3 steps, 1,680 orderings): holder-commit violations are 0 on the original and 990 on M9. Safety violations are 0 on both. (`test-t39-original.json`, `test-t39-m9-mutant.json`)

The unchanged `test_t39.py` fails 3 tests on the mutant (`T39_04`, and the two `T39_05` tests) and passes all 6 on the original.

## T39-06: legal paths

- Legal sequential flow with the production 60 s timeout and original `_conn`: `W1 = DONE`, `W2 (same effect) = EXISTING_DONE` with no send, `W4 (new effect) = DONE`, replay of `W1 = WARRANT_ALREADY_CONSUMED`, and one applied mutation per effect. Passes on original and mutant.
- Competing holder under the original code commits without a wrong rejection, and no deadlock occurs. The harness is non-blocking, so this is a property of the schedule, not a timing result.
- The full Task 34 suite (`test_t34.py`, 16 tests, unchanged) passes on the original: 16 tests, 0 failures, 0 errors, 206 controller invocations.

## T39-07: cross-model semantics (Task 34 vs Task 38)

| Aspect | Task 34 `t34.py` | Task 38 `rsv.py` |
|---|---|---|
| Write lock | `BEGIN IMMEDIATE` in `_begin`, used by every write transaction | `BEGIN {BEGIN_MODE}` in every write function |
| Atomic boundary | Store (`store.db`): warrant consume and effect INTENT in one transaction. Mutation is in a **separate file** (`resource.db`), applied after the store commit, so store-commit and resource-apply are **not** one atomic boundary. Crash between them is handled by the INTENT/SENT/UNKNOWN protocol. | Reservation state, consumption record, and mutation in **one** SQLite file, one transaction. |
| Fence | Store generation, plus resource high-water mark read in a pre-flight outside the store transaction | Epoch in the same file, re-checked inside the consume transaction |
| Concurrency oracle before T39 | At most one success, applied ≤ 1 (`T34_07`). Holder property not checked. | T38-04 invariant, plus T38-10 fixed schedule |
| M9 status | Original test: nondeterministic (10/30 kills here). T39 holder-commit counterexample: 30/30. | T38-10 fixed schedule: 30/30 (Task 38 model only). |

The mechanism is shared: under `DEFERRED`, a reader can make the holder's COMMIT fail. The Task 38 M9 run showed the same flip (holder CONTENTION at commit, competitor CONSUMED). That is a structural similarity, not an inheritance. A PASS for `rsv.py` does not prove anything about `t34.py`, because the two models have different boundaries (one file versus two files) and different fixed schedules. Each has its own evidence in this report.

## T39-08: regression gates

| Gate | Result | Evidence |
|---|---|---|
| Rust workspace, `cargo test --workspace --offline --locked -j 1`, `CARGO_TARGET_DIR=/var/tmp/nstar-target`, 3 runs | 519 pass / 0 fail / 0 ignored each run (rc=0) | `workspace-test-run{1,2,3}.txt` |
| `cargo fmt --all -- --check` (official rustfmt 1.8.0) | rc=0, no diff | `fmt-check.txt` |
| `cargo clippy --workspace --all-targets -- -D warnings` (`/var/tmp/nstar-target-lint`) | rc=0, 0 warnings (cached result, zero warnings replayed) | `clippy.txt` |
| `cargo check --workspace` (`/var/tmp/nstar-target`) | rc=0, 0 warnings | `cargo-check.txt` |
| Differential `diff_g3_g2.py` | 24/24 agree, 0 divergence | `differential-stdout.txt`, `os/evidence/g3g2/differential-after-task39.json` |
| Task 34 suite (`test_t34.py`, original) | 16/16 | `test-t34-original-suite.json` |
| Task 39 suite | original 6/6 pass; mutant 3 fail (expected kills) | `test-t39-original.json`, `test-t39-m9-mutant.json` |

Task 39 changed no Rust source and did not modify `t34.py`, `test_t34.py`, or any staged file.

## Limits (non-provable boundaries)

1. The deterministic counterexample runs at busy timeout 0. The production timeout (60 s) changes how long a loser waits, not which transaction wins the write lock. The fixed schedule demonstrates the ownership property under that policy; it does not measure the production wait behavior.
2. The baton scheduler serializes actors at two hook points. It does not enumerate SQLite's internal page-level interleavings. The lock-state transitions it reaches are the ones `run()` can produce.
3. Holder-commit is an oracle chosen from `BEGIN IMMEDIATE`'s stated purpose. It is not derived from a formal specification of the Task 34 protocol.
4. `T34_07` (unchanged) still detects M9 nondeterministically. Task 39 adds the deterministic oracle in `test_t39.py`, but `test_t34.py` was not changed, so the Task 34 suite alone is still not a deterministic M9 gate. This is stated, not hidden.
5. The residual unstructured `sqlite3.OperationalError` on contention is not patched (see T39-02).
6. The two-file boundary (store vs resource) is outside the holder property. Store and resource are not one atomic boundary. Nothing here changes that.
7. The clippy result reused a cached build. Zero warnings were replayed from that cache, but a fresh compile was not forced.

## Reproduce

```
cd os/scripts/t39
python3 make_m9.py                                  # builds /var/tmp/t39/m9 (mutant) and /var/tmp/t39/orig
python3 -W ignore test_t39.py                       # original: 6/6
T39_T34=/var/tmp/t39/m9 python3 -W ignore test_t39.py   # mutant: 3 failures (expected)
python3 repro_t34_07.py /var/tmp/t39/orig 30 out.json   # T39-01 original
python3 repro_t34_07.py /var/tmp/t39/m9 30 out.json     # T39-01 mutant
python3 probe_mech.py                               # SQLite mechanism (3 cases)
```
Worlds are created under `/var/tmp/t39x` and `/var/tmp/t34x` (not the FUSE workspace).
