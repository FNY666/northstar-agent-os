# Task 38 Report: Resource-side reservation and atomic consumption

**Verdict: MODEL_PASS (local single-file SQLite model only).**
External resources without a transactional reservation primitive are **BLOCKED**. This verdict does not close Task 35 B1, does not establish G3, and does not admit any real external effect. Q4 DO-NOT-ADMIT is unchanged.

Git baseline: HEAD `933cb078010d4c104171694741467ff3638f1c0a`. Cached-diff SHA-256 `8364fa274ee836d1d3dbd834608a491a9c6f50b6fcb6058143b62bc3b92372f0`, unchanged. No commit, no push, no PR.

## Protocol

`RESERVED -> CONSUMED | RELEASED | INVALIDATED`. A reservation is not execution authority. Only `consume` writes the protected mutation. It re-checks the fence (`token < epoch` => reject), the expiry, and the state, and it writes the consumption record and the mutation in one `BEGIN IMMEDIATE ... COMMIT` transaction. Rejections are decided before the first write.

Files (`os/scripts/t38/`):
- `rsv.py`: the model (reserve, consume, advance_epoch, release, reclaim, violations, snapshot_hash).
- `worker.py`: one OS process per call. Crash injection is a real `os._exit`, either before COMMIT (inside the boundary) or after COMMIT but before the ACK.
- `enumerate_t38.py`: exhaustive sequence enumerator over 12 operation types.
- `test_t38.py`: 13 tests, all pass, 0 failures, 0 errors, 0 skipped.
- `mutate_t38.py`: 11 mutants applied to scratch copies; originals restored and verified by hash.

## Atomicity scope (stated explicitly)

- Atomicity holds **only** when the reservation ledger and the protected mutation are in the **same SQLite file**, with the write lock taken at `BEGIN` (`BEGIN IMMEDIATE`).
- The model does not claim exactly-once effects in any external system. A "mutation" here is a row in the same file.
- An external resource with no transactional reservation (for example, a remote API with no reserve/commit primitive) is **outside** this model and is BLOCKED. The protocol cannot be made atomic against such a resource by checking a token and then acting.

## Acceptance evidence

| ID | Evidence | Result |
|---|---|---|
| T38-01 | `test_t38.T38_01`: reserve, consume, replay returns REPLAY, a second reservation for the same effect is refused with MUTATION_EXISTS; exactly one mutation row. | PASS |
| T38-02 | `T38_02`: reservation with stale token refused with STALE_TOKEN; file hash unchanged; zero reservations and zero mutations. | PASS |
| T38-03 | `T38_03`: advance_epoch invalidates the reservation; consume refused with INVALIDATED. A second test bypasses invalidation with a raw epoch bump; consume still refuses with STALE_TOKEN (fence re-verified at consume). | PASS |
| T38-04 | `T38_04`: 5 rounds, 2 real OS processes race for one reservation with a 10-second busy timeout. Each round: exactly one CONSUMED, the other REPLAY, one mutation. | PASS (invariant holds; the winner is not specified) |
| T38-05 | `T38_05`: a consume is held open between fence check and mutation (generator at "read"). Concurrent advance_epoch and release both return CONTENTION. After the commit, revocation finds CONSUMED and leaves it alone. | PASS (serialization by lock; see boundary below) |
| T38-06 | `T38_06`: real process killed (`os._exit(77)`) before COMMIT. File hash identical to before; state still RESERVED; zero mutations. Retry consumes once. | PASS |
| T38-07 | `T38_07`: real process killed after COMMIT (`os._exit(78)`) so the ACK is lost. Retry returns REPLAY; one mutation row. | PASS |
| T38-08 | `T38_08`: expired consume refused (EXPIRED); reclaim refused before expiry; reclaim after expiry releases; released reservation cannot be consumed; no mutations. | PASS |
| T38-09 | `T38_09`: old controller holds token 1. New controller advances to epoch 2. Old consume refused (INVALIDATED); old reserve refused (STALE_TOKEN); new owner's consume succeeds once. | PASS |
| T38-10 | `T38_10`: fixed two-connection schedule `X,X,Y,Y,X,X,Y,Y`. Design outcome: X CONSUMED, Y CONTENTION. Matched 30/30 in one process run and 30/30 across 30 separate process runs (`m9-stability.txt`). The DEFERRED variant gives X CONTENTION, Y CONSUMED, which differs 30/30. | PASS (reproducibility of this interleaving only) |

Test totals: 13 run, 0 failures, 0 errors, 0 skipped (`test-t38.json`).

## Exhaustive enumeration (I1 and I2 after every operation)

- I1: no duplicate mutation, no unauthorized mutation, no stale or expired authorization, no consumed-without-mutation.
- I2: a rejected or crashed operation leaves the file byte-identical.

| Length | Sequences | Operations | Consume events | Crash injections | I1 violations | I2 violations | Unexpected errors |
|---|---|---|---|---|---|---|---|
| 3 | 1,728 | 5,184 | 85 | 27 | 0 | 0 | 0 |
| 4 | 20,736 | 82,944 | 1,618 | 490 | 0 | 0 | 0 |
| 5 | 248,832 | 1,244,160 | 25,905 | 7,493 | 0 | 0 | 0 |

Files: `enumerate-len4.json`, `enumerate-len5.json`. The length-3 run is reproduced by the test `T38_11`.

**Unauthorized protected mutations on the competing path: 0.**

## Mutation evidence

11 of 11 killed (`mutation-t38.json`). Original `rsv.py` SHA-256 `ff2d181e77efbc420971c7100066baeebc2d21c74a91d7dd5654ffec57646190` before and after. Restored bit-for-bit: true.

| Mutant | Result |
|---|---|
| M1 no fence recheck at consume | KILLED |
| M2 no fence check at reserve | KILLED |
| M3 advance does not invalidate | KILLED |
| M4 no expiry check at consume | KILLED |
| M5 no expiry check at reclaim | KILLED |
| M6 fence read moved out of the check | KILLED |
| M7 commit before mutation | KILLED |
| M8 no consumption record | KILLED |
| M9 `BEGIN DEFERRED` (lock not claimed at BEGIN) | KILLED |
| M10 replay not recognised | KILLED |
| M11 revocation ignores lock contention | KILLED |

**M9 history.** The first Task 38 run had M9 surviving. The cause was a defect in my test, not in the model: the design run forced `BEGIN_MODE="IMMEDIATE"`, which overrode the mutant. The fix makes the design run use the module's own `BEGIN_MODE`, and the test asserts that it is `IMMEDIATE`. After the fix, M9 is killed and the stability check is 30/30.

## Gates

| Gate | Result |
|---|---|
| Rust workspace regression (`cargo test --workspace --offline --locked -j 1`, `CARGO_TARGET_DIR=/var/tmp/nstar-target`), 3 runs | 519 pass / 0 fail / 0 ignored, each run (rc=0) |
| `cargo fmt --all -- --check` (rustfmt 1.8.0 official, rc=0) | PASS, empty output |
| `cargo clippy --workspace --all-targets --offline --locked -- -D warnings` (`CARGO_TARGET_DIR=/var/tmp/nstar-target-lint`) | PASS, rc=0, 0 warnings |
| `cargo check --workspace --offline --locked -j 1` (default toolchain 1.85.1) | PASS, rc=0, 0 warnings |
| Differential `diff_g3_g2.py` | 24/24 agree, 0 divergence (`differential-after-task38.json`) |
| Stability of M9 check | 30/30 across separate processes |

Task 38 changed no Rust source. The Rust gates confirm the Task 37 baseline is still green.

The 519 figure is the same as the Task 34 background run (`/var/tmp/ws34_{1,2,3}.log`), which is now resolved. It totals 519 pass in each of the three runs. The earlier "outcome unknown" item is closed.

Task 37 remaining items, now resolved: the `_resource_preflight` removal mutation was run (killed, 2 of 5 failing; `os/evidence/task37/mutation-t37.json`), and the Rust regression was run (519).

## Non-provable boundaries

1. **Single file only.** Atomicity is provided by SQLite on one file. It is not provided across files, machines, or processes that do not share that file.
2. **External resources.** Protocols against external resources need a transactional reservation primitive from the resource. Without one, the protocol cannot be made atomic and is BLOCKED.
3. **Lock versus revocation (T38-05).** A revocation during the window is refused because the write lock is held, not because the model reorders it. A revocation issued by a party that cannot see the lock (another host, or a stale mount that doesn't honor locks) is outside the model.
4. **Crash coverage.** Crashes are process exits (`os._exit`) at two points. Power loss, torn writes, and fsync failure are not tested. `synchronous=FULL` is set but not validated under power loss.
5. **Process race (T38-04).** The test asserts an invariant for any schedule. It does not assert which process wins.
6. **Enumeration scope.** The enumerator runs sequential transactions on one connection for lengths up to 5, over 12 operation types. This covers transaction-level serialization orders. It does not enumerate statement-level interleavings inside SQLite. Those are excluded by the `BEGIN IMMEDIATE` lock, which is itself tested.
7. **Time.** `now` and `expires` are injected integers. There is no wall clock and no lease renewal. Real clock skew is not modeled.
8. **Task 34 model M9 remains open.** This work stabilizes M9 for `rsv.py` only. The Task 34 model (`t34.py`) has its own `BEGIN DEFERRED` survivor, and the earlier Task 34 M9 detection rate (2 of 11 across Task 37 probes) is unchanged. Task 38 does not close that.
9. **Witness rollback** is not solved. Whole-file rollback of the ledger is not detected by this model.
10. **No G2 or G3 PASS** is claimed from the test counts. Task 35 B1 and real external effect admission remain open.

## Reproduce

```
cd os/scripts/t38
T38_EVIDENCE=/var/tmp/t38x/ev.json python3 test_t38.py        # 13 tests
python3 enumerate_t38.py 4 out.json                          # exhaustive, length 4
python3 mutate_t38.py out_mut.json                           # 11 mutants, originals restored
```
Worlds are created under `/var/tmp/t38x` (not on the FUSE workspace; SQLite locking is unreliable there).
