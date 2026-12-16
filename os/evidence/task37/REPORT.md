# Task 37 report: fix RESOURCE_STALE_TOKEN divergence (found in Task 36)

Status: divergence fixed. Differential 24 of 24 agree. No G2 or G3 PASS declared. No PR, commit, or merge.
Scope: scripts/t34/t34.py (fix), scripts/t37/ (tests, mutation, probe), scripts/g3g2/ (adapter now native). G2 model unchanged.

## Fix
1. Pre-flight (zero side effect): read-only check against the resource high-water mark before any write. A rejection leaves no consumed warrant, no effect row, no resource-side record.
2. Race path (fenced after pre-flight): explicit atomic record. Effect SENT -> ABORTED with result REJECTED_BY_RESOURCE_FENCE, then Reject raised. Warrant stays CONSUMED. Not zero side effect, by design (see limits).
3. _send raises instead of returning a status dict.

## Results
- Differential (scripts/g3g2/diff_g3_g2.py): 24 of 24 agree. Before fix: 23 of 24 (evidence/g3g2/differential.json). After fix: evidence/g3g2/differential-after-task37.json.
- Probe (scripts/g3g2/probe_resource_divergence.py): after rejection, warrant ISSUED, no effects row, no arrivals row.
- Task 37 tests (scripts/t37/test_t37.py): 5 tests, 0 failures (evidence/task37/test-t37.txt).
- Task 34 tests (scripts/t34/test_t34.py): 16 tests, 0 failures, 0 errors (evidence/task34/test-results.json refreshed).
- Task 37 mutation (scripts/t37/mutate_t37.py): 4 of 4 killed (evidence/task37/mutation-t37.json).
- Workspace regression: 519 pass / 0 fail / 0 ignored, x3 (logs /var/tmp/t37_ws_{1,2,3}.log). Rust unchanged.
- fmt --check exit 0. clippy -D warnings exit 0 (0 warnings, lint dir). check exit 0.

## Task 34 mutation: nondeterministic
Task 34 refresh (single full run): 9 of 9 killed. However M9 (BEGIN IMMEDIATE -> DEFERRED) is nondeterministic:
- Task 34 original run: survived.
- Task 37 full run: killed.
- Task 37 probe batch 1 (5 runs): 0 killed (console only, not saved).
- Task 37 probe batch 2 (5 runs): 1 killed (evidence/task37/probe-m9-stability.txt).
Across 11 runs M9 was killed 2 times. Conclusion: M9 is not deterministically detected. The Task 34 concurrency test (T34-07) does not force the interleaving. Fixing this needs a deterministic lock-holding test design (not done here).

## Limits
1. Race path is not zero side effect. Zero side effect there needs a resource-side reservation protocol (not implemented). Same gap as Task 35 B1.
2. Race path records a STALE arrival in the resource, kept as explicit evidence.
3. The effect is terminal ABORTED after the race. A retry needs a new effect_id.
4. T34-07 concurrency and M9 detection are nondeterministic (above).
5. Not wired into RCP. G2 and G3 remain unpassed.

## Baseline
HEAD 933cb078; staged cached-diff SHA-256 8364fa27... unchanged; 10 staged files; Cargo.toml/Cargo.lock unchanged; no commit, push, PR, or merge.
