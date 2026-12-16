# Task 35 report: G2 ten rejection reasons (offline local model)

Status: LOCAL_MODEL. 10/10 reasons testable; 3 items BLOCKED. Not a G2 PASS.
Implementation: os/scripts/g2/ (Python stdlib sqlite3). No real provider, no credentials.
Note: the ten reasons were drafted from existing Task 30-34 codes at user direction (choice 2).

## Per-reason results (defect world raises the exact code and state hash is unchanged;
## clean world accepts the same action)
1 FENCED                          PASS  no side effect
2 WARRANT_BAD_MAC                 PASS  no side effect
3 WARRANT_EFFECT_MISMATCH         PASS  no side effect
4 WARRANT_STALE_GEN               PASS  no side effect
5 WARRANT_ALREADY_CONSUMED        PASS  no side effect
6 EFFECT_HASH_MISMATCH            PASS  no side effect
7 EFFECT_UNKNOWN_RECONCILE_FIRST  PASS  no side effect (state seeded)
8 EFFECT_ABORTED                  PASS  no side effect (state seeded)
9 RESOURCE_STALE_TOKEN            PASS  pre-flight path only (see B1)
10 WITNESS_BEHIND_LOCAL           PASS  local, read-only (see B2)
Extra (not counted): WARRANT_UNKNOWN PASS, EFFECT_IN_PROGRESS PASS (seeded).

## BLOCKED
B1 Resource race window: fence between pre-flight and send yields a post-write rejection. Zero side effect needs a reservation protocol (not implemented).
B2 Independent witness: witness and controller share host and disk; external independence not demonstrated (Task 33 boundary).
B3 Real provider rejection codes: no real provider, no credentials (forbidden).

## Tests (scripts/g2/test_g2.py)
4 tests, 0 failures, 0 errors. Differential cases: 12 (10 + 2 extra). Coverage test: each of the ten has a defect run.

## Mutation (scripts/g2/mutate_g2.py, mutation-g2.json)
5 mutants, 4 killed.
- M1 write-before-check inside the same transaction: SURVIVED. Equivalent under the single BEGIN IMMEDIATE transaction (rollback hides the write). Documents that zero side effect relies on single-transaction, decide-before-write design.
- M2 no resource pre-flight: KILLED. M3 no ABORTED check: KILLED. M4 no witness check: KILLED.
- M5 autocommit write to resource file before rejection: KILLED (state hash catches external side effects).

## Gates
- Workspace regression: 519 pass / 0 fail / 0 ignored, x3 (logs /var/tmp/g2_ws_{1,2,3}.log). Rust unchanged by Task 35.
- fmt --check: exit 0. check: exit 0. clippy -D warnings: exit 0 with CARGO_TARGET_DIR=/var/tmp/nstar-target-lint.
- Process note: one clippy run in a shell where CARGO_TARGET_DIR pointed at the test target dir failed with E0514 (artifacts from mismatched rustc). Re-run with the lint dir passed. Code was unchanged.
- Python scripts: no ruff or pyflakes offline; not lint-checked.

## Limits
1. The ten reasons are drafted by this task, not an external G2 specification.
2. Task 34 resource records STALE arrivals on rejection; this model does not, and the difference is not reconciled here.
3. Two files (store and resource) are not atomic together; crash atomicity is out of scope (Task 34).
4. EFFECT_UNKNOWN, EFFECT_ABORTED, EFFECT_IN_PROGRESS states are seeded in tests, not produced by fault paths.
5. Not wired into RCP. No G2 PASS declared.

## Baseline
HEAD 933cb078; staged cached-diff SHA-256 8364fa27... unchanged; 10 staged files; no commit, push, or merge.
