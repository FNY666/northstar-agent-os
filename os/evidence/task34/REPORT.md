# Task 34 report: warrant single-use and effect idempotency (local model)

Status: MODEL_PASS (local SQLite + simulated resource). Not G3 PASS.
Rust SQLite backend: BLOCKED (no offline SQLite crate; Cargo.toml/Cargo.lock unchanged).
Implementation: os/scripts/t34/ (Python stdlib sqlite3). No real provider, no credentials.

## Acceptance (scripts/t34/test_t34.py: 16 tests, 0 failures, 0 errors, 206 process invocations)
- T34-01 PASS  same warrant repeated: one application.
- T34-02 PASS  two warrants, same effect: second returns EXISTING_DONE, zero sends.
- T34-03 PASS  crash after consume recovers exactly once from INTENT; crash after resource commit recovers from resource evidence.
- T34-04 PASS  lost ACK / lost request leaves UNKNOWN; recovery and reconcile never resend.
- T34-05 PASS  re-signed warrant after UNKNOWN is refused (EFFECT_UNKNOWN_RECONCILE_FIRST), zero sends.
- T34-06 PASS  effect id bound to another hash rejected; tampered warrant MAC rejected.
- T34-07 PASS  8 concurrent processes, one application. Invariant holds for every interleaving; interleaving is not forced.
- T34-08 PASS  revived gen-1 controller rejected (FENCED); resource rejects stale token; stale in-process controller cannot finish after takeover.
- T34-09 PASS (no claim)  DB rollback without evidence reports rollback_protection=NOT_PROVIDED. Control without resource idempotency shows 2 applications.
- T34-10 PASS (boundary reproduced)  witness-only rollback rejected (WITNESS_BEHIND_LOCAL); joint consistent rollback accepted, as in Task 33.

## Fault matrix (crash point x resource fault, 3 x 5 = 15 cases)
Asserts applied <= 1, UNKNOWN never resent, recovery idempotent. All pass. See test-results.json.

## Mutation (scripts/t34/mutate.py, mutation-t34.json)
9 mutants. Original Task 34 run: 8 killed, 1 survived. Task 37 refresh (single full run): 9 killed.
CAUTION: M9 is nondeterministic. Across 11 runs (Task 37: one full run killed it; two isolated probes of 5 runs each, 0/5 and 1/5 killed; see evidence/task37/probe-m9-stability.txt), M9 was killed 2 times and survived 9 times. M9 is therefore NOT deterministically detected.
- SURVIVED: M9 BEGIN IMMEDIATE -> BEGIN DEFERRED. The concurrency test does not force the interleaving that exposes a weaker lock.

## Gates
- Workspace regression: 519 pass / 0 fail / 0 ignored, x3 (logs /var/tmp/ws34_{1,2,3}.log). Rust unchanged by Task 34.
- Duplicate application: 0 (every key applied <= 1 in all tests except the deliberate control T34_09c, which disables resource idempotency, and in all matrix cases).
- UNKNOWN resend: 0.
- fmt --check exit 0 (rustfmt 1.8.0, official toolchain). clippy -D warnings exit 0 (1.85.1). check exit 0.
- Python scripts: no ruff or pyflakes available offline; not lint-checked.
- Tooling note: first workspace run failed only in doctests because /usr/bin/rustdoc mismatched the official rustc. Fixed with RUSTDOC=/var/tmp/rust-official/bin/rustdoc. Unit and integration tests were 0 failed in both runs.

## Limits
1. SQLite atomicity covers local state only; it is not external exactly-once.
2. Resource is simulated (own SQLite file). Its idempotency key is an assumption of the model.
3. Witness and controller share one host and disk: not an independent fault domain (Task 33 boundary).
4. DB rollback without external evidence is undetectable; the system says so.
5. Joint store+witness rollback is accepted (boundary).
6. SENT without resource evidence becomes UNKNOWN (conservative; operator resolves to ABORTED).
7. Concurrency interleavings are not forced deterministically (M9).
8. Power loss and fsync failure not tested; PRAGMA synchronous=FULL only.
9. Schema provisional, not frozen.
10. Not wired into RCP. No G3 PASS declared.

## Baseline
HEAD 933cb078; staged cached-diff SHA-256 8364fa27... unchanged; 10 staged files; no commit, push, or merge.
