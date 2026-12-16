# Task 36 report: G3 x G2 differential

Assumption: no G3 definition exists in the workspace. G3 = Task 34 two-layer SQLite model (scripts/t34/t34.py). G2 = Task 35 ten-reason model (scripts/g2/g2_model.py). If another definition was meant, the results must be redone.
Status: differential report only. No G3 PASS and no G2 PASS declared. No model or test changed.

## Method
12 scenarios (10 reasons plus 2 extras), each in a defect world and a clean world = 24 worlds, run through one adapter per model.
D1 decision: same reason code in defect world, ACCEPT in clean world.
D2 side effect: full state hash of store, witness, resource files unchanged on reject.

## Result: 23 of 24 agree
Only divergence: RESOURCE_STALE_TOKEN, defect world.
- G2: rejects, no writes.
- G3 (t34): returns {'status': 'FENCED_BY_RESOURCE', 'reject': 'RESOURCE_STALE_TOKEN'} without raising. Writes: warrant W1 -> CONSUMED (consumed_gen=1); effect E1 -> SENT (left dangling); resource arrivals gets (E1, token 1, STALE).
Probe: scripts/g3g2/probe_resource_divergence.py.

## Implication
t34 _send swallows the resource rejection. A caller that checks only exceptions treats it as success, and the warrant is already burned. Task 34's zero-side-effect claim does not hold on this path. Task 34 is not changed here. Fix options: pre-flight read-only check before any write (as in Task 35), or raise from _send and roll back in the same transaction. Either changes Task 34 evidence and needs its own task.

## Other notes
- The adapter maps t34's FENCED_BY_RESOURCE to REJECT for comparison. This is a translation, not t34's native contract.
- Both models are local. Witness independence and resource race window remain BLOCKED (Tasks 33, 35).
- Rust: no source changed since the last 519 x3 run (Task 35). Not re-run here.
- Python: no ruff or pyflakes offline; not lint-checked.

## Files
scripts/g3g2/diff_g3_g2.py, scripts/g3g2/probe_resource_divergence.py, evidence/g3g2/differential.json.

## Baseline
HEAD 933cb078; staged cached-diff SHA-256 8364fa27... unchanged; no commit, push, or merge.

## Addendum (Task 37): divergence fixed
The RESOURCE_STALE_TOKEN divergence found above is fixed in Task 37 (t34.py pre-flight, atomic record on the race path, native raise instead of status dict).
Re-run after the fix: 24 of 24 agree (evidence/g3g2/differential-after-task37.json). The pre-fix result (23 of 24) is kept in differential.json for history.
