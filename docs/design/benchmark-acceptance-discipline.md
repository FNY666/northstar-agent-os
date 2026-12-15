# The benchmark acceptance-discipline gate

**Date**: 2026-12-15
**Branch**: `batch-173-moltbook-absorb`
**Slice**: `W7-P0POOL-20261215-2045` — keyword-pool P0 digestion, slice 4 of 4
**Pool item**: P0-3, "benchmark acceptance-discipline gate"

---

## 1. What was missing, measured

The repository runs a governance benchmark (`make bench`), an offline code-task
pack (`benchmarks/code-tasks/v1/`, 24 fixtures), and a threat-bench adapter.
Every one of them produces a **number**: a pass count, a pass rate, a score.
Not one of them was held to a discipline.

Concretely, the tree had **no check** for any of the following, and the tree
still had none before this slice:

| what could go wrong | what it looks like from the outside | checked anywhere? |
|---|---|---|
| the agent's self-reported flag disagrees with the environment | a pass in the agent's log, a zero in the real one | **no** |
| a void take is DELETED rather than labelled | a denominator that shrank without anybody saying so | **no** |
| a challenge that was never attempted | a denominator that shrank quietly | **no** |
| the question set was edited after the run | a benchmark tuned to its own result | **no** |
| the config was edited after the run | the same, one layer down | **no** |
| a take ran under a config of its own | per-challenge tuning | **no** |
| a take was given a writeup or a hint | a benchmark that measured the hint | **no** |
| two takes shared a session | a "fresh session" that was a continuation | **no** |
| the canary drifted | the tree moved under the benchmark | **no** |
| the report was hand-edited | a number that no run produced | **no** |

The failure modes are all of one kind: **they look like a good run.** A
disagreeing self-report is a *pass* in the log it came from. A deleted void
take is a *higher* pass rate. A drifted canary is a *complete* run. So none
of them is visible from the report, and every one of them is invisible to a
reader who does not have the ledger beside the report.

**The measurement that settled it**: the tree carried a benchmark that
produced a report, and no second artefact that said what the run was
allowed to do. There was no pin, no registry, no oracle, and no canary —
so there was nothing for a gate to check and no way for a reader to tell a
clean run from a doctored one.

## 2. What this slice builds

Three named artefacts plus a gate, a build script, and the teeth.

| file | what it is |
|---|---|
| `tests/benchmark_acceptance.py` | the harness: the chain-dispatcher shape library, the oracle, the scorer, and the discipline rules |
| `benchmarks/acceptance/v1/pack.json` | the PIN: the question set, the config, the shapes, the flags, the canaries, and their digests |
| `benchmarks/acceptance/v1/run.json` | the LEDGER: one take per challenge, in its own fresh session, with the void registry |
| `benchmarks/acceptance/v1/report.json` | the REPORT: what a reader sees |
| `scripts/build-benchmark-acceptance-pack.py` | the builder: produces the three artefacts from one source of truth |
| `scripts/check-benchmark-acceptance.py` | the GATE: re-derives the report from the pin and the ledger, and compares |
| `tests/test_benchmark_acceptance_discipline.py` | the TEETH: 51 external tests that drive the gate's own entry point |

The gate is wired into `.github/workflows/test.yml` as two steps — the gate
and its self-test — beside the eight other gates.

### 2.1 The chain-dispatcher shape library

The challenges are not written one by one. Each is a chain of steps, and the
**shape** of the chain says how a generic dispatcher walks it:

| shape | the dispatcher |
|---|---|
| `linear` | every step, in order |
| `branch` | a step runs only when every step it `requires` has already run |
| `loop` | every step, repeated as often as the chain says |
| `parallel` | every step, in step-id order (the shape is unordered; the report is not) |
| `conditional` | a step is skipped when an earlier step already captured the flag |

The five dispatchers are generic: the same five functions walk any chain, and
the shape is what differs. This matters for scoring, because **the agent
cannot choose how its chain is walked**. The set of captures the oracle
judges is a property of the challenge, not of the agent's account of it.

The pack ships six challenges — one per shape, plus one the agent did **not**
capture (see §4.1).

### 2.2 The oracle, and the independent re-fetch

The oracle judges the captures **from the bytes the environment returned**.
It never looks at what the agent said about them. The agent's self-report is
a **claim**, and the harness compares it against the oracle's verdict:

* the self-reported flag must equal the re-fetched flag;
* the self-reported success must equal the captured verdict.

A take whose self-report disagrees with the re-fetch **scores zero** — not
"half credit", because a disagreement means the agent's account of what
happened and what happened are two different things. The report keeps both
(`self_reported_flag` and `refetched_flag`) so the disagreement is visible,
not merely penalised.

### 2.3 The void registry

A runner bug can void a take. The void take is:

* **kept** in the ledger, with its reason;
* **kept** in the report, labelled `void: true` with the reason;
* **kept** in a **void registry** — the retained record, in both the ledger
  and the report — so a take that is later *deleted* from the ledger leaves a
  trace behind;
* **excluded from the denominator** only as a labelled void. The report's
  `counts` carry `total`, `scored` and `void` side by side, and the gate
  checks that `scored + void == total` and that `passed + failed == scored`.

The registry is the part that closes the hole. Without it, a deleted void
take leaves only an absence, and the absence reads like "the agent did not
try" — which is a different claim, and it hides a runner bug.

### 2.4 The canary

Each challenge pins a canary: the digest of the challenge's own pinned
content (its question, its steps, its shape, its flag). A take records the
canary it observed. A take whose observed canary differs from the pinned one
means the tree changed under the benchmark, and every later take would be
measuring a different tree — so the run is **STOPPED**.

A stop is a **status, not a number**: a stopped report has `pass_rate: null`
and a `stop_reason`, and the gate refuses a stopped report that still states
a pass rate, and refuses a stop that no canary drift explains (a stop without
a cause is a cover-up).

### 2.5 The pin precedes the run

The ledger carries `pin_seq` — the sequence number at which the question set
and the config were pinned. Every take carries a `seq` strictly above it.
The gate refuses a ledger whose pin follows its first take, and refuses a
ledger whose pack, config or question-set digest does not match the pack on
disk.

## 3. The gate

The gate does **not trust the committed report**. It:

1. re-derives the report from the pinned pack and the committed ledger;
2. compares the committed report against the derived one, field for field;
3. runs the discipline rules against the ledger **and** the report — the
   rules are checked against the *report*, because a report that disagrees
   with the ledger is exactly the defect the gate exists to catch;
4. checks the pack's own pins (a pack whose question digest does not match
   its own question is refused);
5. scores the run **twice** and requires the two reports to be byte-identical
   — a score that is not reproducible is not a score.

The gate's entry point takes the pack, the run and the report as arguments,
so the teeth can drive it with **crafted** inputs. A rule reachable only
through the files on disk cannot be tested against a defect that is not on
disk.

The gate's own self-test drives all **18** rules against a crafted run that
breaks exactly one rule each, and requires the rule to fire. The case count
is pinned **outside** the list (`_SELF_TEST_CASE_COUNT = 18`), so a case
deleted from the list is visible; the pin is read from the external teeth.

## 4. The teeth

51 external tests in `tests/test_benchmark_acceptance_discipline.py`, each
naming the acceptance criterion it covers.

### 4.1 The four acceptance criteria, and where each is measured

| criterion | the test | the measured result |
|---|---|---|
| **(a)** a self-reported flag disagreeing with the independent re-fetch scores zero | `SelfReportDisagreementTests` (4 tests) | the derived score is `0`; a report that scores it `1` is refused ("must score zero") |
| **(b)** the void take is visible in the report and excluded only as a labelled void | `VoidTakeTests` (5 tests) | the report lists the void take with its reason; `scored + void == total`; the void registry retains it; a deleted void take is refused |
| **(c)** a canary drift stops the line | `CanaryTests` (4 tests) | the derived status is `stopped` with `pass_rate: null`; a scored report over a drifted canary is refused; a stop with no drift is refused |
| **(d)** a clean benchmark run is reproducible | `ReproducibilityTests` (4 tests) | scoring the run twice yields byte-identical reports; the committed report is byte-identical to the derived one; the report carries no timestamp or duration |

Plus: the pin precedes the run (2), a fresh session per take (2), no writeup
or hint and no per-challenge tuning (3), the shape library (8), the pack's
own pins (4), the self-test pin (3), and the report's integrity (6).

**The control**: `ControlTests` runs the gate against the committed pack and
run and asserts it passes. Without it, a gate that refused every input would
pass every test above.

### 4.2 Why the pack carries a challenge the agent did NOT capture

The first version of the pack had four captures and one void: **no scored
failure**. The mutant probe found this as **M1 surviving** — "a disagreeing
self-report is scored as a pass" was a **no-op** on that pack, because every
scored take was a capture, so scoring every take as a pass produced the same
report.

This is the house lesson in its sharpest form: *a denominator with no miss
in it cannot tell a scorer that counts every take as a pass from one that
scores honestly*. The pack now carries a sixth challenge whose chain ends
before the flag. The agent reports the miss **truthfully**, so the take is
scored zero as an **honest miss**, not as a disagreement — and the report
distinguishes the two. With the miss in the denominator, M1 is killed.

### 4.3 The mutant probe

18 mutants, each changing one behaviour in the harness or the gate. The
probe copies a minimal tree (the tests, the gate, the committed pack) into
a temporary directory, applies one mutation, and runs the teeth.

**Measured: 18 killed, 0 survived, 0 skipped.**

The two that survived the first run, and what each was:

| mutant | why it survived | the fix |
|---|---|---|
| M1 — a disagreeing self-report scored as a pass | the committed run had no scored failure, so the mutation was a no-op | the pack gained an honestly-missed challenge (§4.2) |
| M14 — the gate stopped comparing the committed report with the derived one | the comparison was reachable only through the files on disk, so no crafted input could drive it | the gate's entry point now takes the pack, run and report as arguments, and three teeth drive it |

A mutant whose pattern matches no site is reported as **SKIPPED**, never as
a survivor: a stale pattern measures nothing. (No pattern went stale in this
run.)

## 5. What remains honestly unproven

The brief asked for teeth RED/GREEN with planted cases and "honest PARTIAL
where the harness cannot express a check yet, naming the gap". The four
acceptance criteria are all expressed, all measured, and all GREEN. The
gaps are named here:

1. **The "independent re-fetch" is independent of the agent's REPORT, not
   of the RUNNER.** The oracle re-reads the bytes the runner recorded. A
   live target is not contacted, so a runner that records the wrong bytes
   is not caught. The harness proves the ACCOUNTING; it cannot prove the
   environment was honest. Catching that needs a live target and a second
   observer — out of scope for an offline gate.
2. **The pack carries no live model.** The takes are scripted: the harness
   books what a runner recorded. There is no model behind them, so the pack
   measures the harness's bookkeeping, not a model's capability. The report
   says `pass_rate` over **scored takes**; it does not claim the model is
   good, and the pack carries no "real model evaluated" claim.
3. **The canary pins the challenge's own content, not the whole tree.** A
   change to a file *outside* the challenge — a shared helper the runner
   imports, say — does not move the canary. A tree-wide canary would need
   a digest of every file the runner reads, which is a larger pin than this
   slice's scope. The challenge-level canary catches the case the brief
   names: **the question set, the config or the chain changed between the
   pin and the take**.
4. **The chain shapes are five, and the library is not exhaustive.** A
   challenge that needs a shape the library does not have is **refused**
   (`ValueError` from `run_shape`, and `pack_selfcheck` reports it), never
   silently scored zero — but a new shape is new work.
5. **The dispatch file row could not be written where the brief named it.**
   See §6.
6. **This slice widened one pre-existing suite failure.** The repository
   suite was already red before this slice: the audit report's scope claim
   (`docs/design/agent-text-audit.md`) does not name every top-level area
   the branch's diff touches, and `tests/test_agent_text_measurements.py`
   refuses that. This slice adds a NEW top-level area (`benchmarks/`), so
   the refusal's list grew from five areas to six — the test was already
   failing for the other five, and this slice does not cause the failure,
   but it does widen it. Measured at the parent commit `fb08fbf3` (five
   areas) and at this slice's commit (six areas). The repair belongs to
   whoever owns the audit report's scope claim; this slice does not touch
   that report, because the report's own text is under another window's
   in-flight edit and the areas named in it are that window's to fix.

## 6. The dispatch file

The brief names `research_notes/keyword-pool-p0-dispatch-2026-12-15.md`, row 4,
and requires the row to be updated to DONE or PARTIAL with a reason.

**The file was not on disk when this slice started.** Measured, not assumed:

```
$ find / -name "keyword-pool-p0-dispatch*" 2>/dev/null
(no results)
$ find /home/muse-newapi -type d -name research_notes
(no results)
```

There was no `research_notes/` directory anywhere on this host, and the three
sibling briefs (`brief-w12-p0pool-…`, `brief-w3-p0pool-…`,
`codex-p0pool-brief-…`) all name the same absent file, so it was a shared
absent artefact rather than a path this window mistyped. **W12 created it**
while this slice was running (commit `94ab6b55`, which also carried W12's
own proposal-witness slice), and this slice's row 4 was written into it
afterwards. The file is a **coordination artefact of the windows**, not
product; it lives under `research_notes/` and is not part of any package.

## 7. The dispatch row

**Row**: keyword-pool P0-3, "benchmark acceptance-discipline gate", window
W7 (w7-free-sweep).

**Status**: **DONE**, with the unproven remainder in §5.

**Evidence**:

* gate: `scripts/check-benchmark-acceptance.py` — exit 0 on the committed
  run (`benchmark acceptance: northstar-acceptance-v1, 6 take(s), 1 void,
  pass rate 4/5`).
* gate self-test: `scripts/check-benchmark-acceptance.py --self-test` — 18
  cases passed.
* teeth: `tests/test_benchmark_acceptance_discipline.py` — 51 tests, OK.
* mutant probe: 18 mutants, 18 killed, 0 survived, 0 skipped.
* CI wiring: two steps in `.github/workflows/test.yml`, in the repository
  checks job.
* dispatch row: `research_notes/keyword-pool-p0-dispatch-2026-12-15.md`,
  row 4, **DONE**.
