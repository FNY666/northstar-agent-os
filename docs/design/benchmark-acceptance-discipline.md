# The benchmark acceptance-discipline gate

**Date**: 2026-12-15 (slice 28), 2026-12-16 (slice 29), 2026-12-16 (slice 30)
**Branch**: `batch-173-moltbook-absorb`
**Slice**: `W7-P0POOL-20261215-2045` — keyword-pool P0 digestion, slice 4 of 4
**Slice**: `W7-NEXT-20261216-0154` — slice 29, the gap slice 28 named
**Slice**: `W7-NEXT-20261216-0254` — slice 30, the two gaps slice 29 named
**Pool item**: P0-3, "benchmark acceptance-discipline gate"

> **Slice 29** closes the gap slice 28 named in its own §5.1: *"The
> 'independent re-fetch' is independent of the agent's REPORT, not of the
> RUNNER."* It adds a **second recording channel** to every take, and a
> **registration path** for the sixth shape. Both are described in §2.6
> and §2.7; the honest remainder moves from §5.1 to §5.1 as well.
>
> **Slice 30** closes the two gaps slice 29 named: §2.8 gives the second
> channel a **genuinely separate process** that reads the evidence
> source for itself, and §2.9 gives a registered dispatcher an **expected
> walk** the author's intent is pinned against. The honest remainder
> moves to §5.1 and §5.4.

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
| `tests/test_benchmark_acceptance_discipline.py` | the TEETH: 99 external tests that drive the gate's own entry point |
| `scripts/acceptance-second-channel.py` | the SECOND PROCESS: reads the evidence source for itself, given a directory and a challenge id, and nothing else |
| `benchmarks/acceptance/v1/source/<challenge>/` | the evidence SOURCE: one file per step plus a manifest, so a separate process has something to read |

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

The pack ships eight challenges — one per shape, one the agent did **not**
capture (see §4.2), and two whose shapes are **registered** rather than
built in (see §2.7).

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

### 2.6 Two channels, and the refusal by name

Slice 28's §5.1 named the gap: the oracle re-read **the bytes the runner
recorded**, so the "independent re-fetch" was independent of the agent's
*report* but not of the *runner*. A runner that recorded the wrong bytes
produced a self-consistent report and the gate had nothing to compare it
against.

Slice 29 closes that as far as an offline fixture can. **Every take now
carries two accounts of what happened**:

| field | what it is |
|---|---|
| `evidence` | the **runner's** record — the bytes the runner says the environment returned |
| `independent_capture` | the **second channel's** record — the same evidence, captured through a different channel |
| `evidence_channel` / `independent_capture.channel` | the name of each channel, so a refusal can name them |

The two accounts must agree **byte-for-byte** on the captured evidence. The
harness compares three things, and any one of them failing is a **refusal**:

1. the **flag** — the second channel's flag must equal the runner's;
2. the **success verdict** — whether the capture succeeded;
3. the **bytes** — the captured byte strings must be identical.

The third clause is the one the flag comparison cannot stand in for. Flag
agreement implies success agreement (the success verdict is *derived* from
the flag), so a comparator on the flag alone already implies the second
clause — and comparing the bytes catches a case the flag cannot: **two
channels that agree on the answer and disagree on everything else**. A
scorer that only compares the answer calls that a pass; it is not one.

**A refusal is not a score.** The rules are:

* a take whose channels disagree is **REFUSED**, and its score is `None` —
  **not** `0`. A zero is a statement about the *agent's* performance; a
  refusal is a statement about the *run's* integrity, and folding the two
  together would let a broken run look like a bad agent;
* a take that carries **no** second channel is refused the same way ("it has
  one account of what happened, and one account cannot contradict itself");
* a **void** take is exempt — a voided take has no evidence to corroborate,
  and refusing it would misfile a runner bug as an integrity failure;
* a refused take is **counted apart** from the voids: `scored + void +
  refused == total`. Folding refusals into the void count would hide them;
* a refused take is **retained in a refusal registry** (challenge id,
  session id, seq, reason, both channel names), so a refused take that is
  later *deleted* from the ledger leaves a trace behind — the same
  mechanism the void registry uses, for the same reason;
* a report that **scores** a refused take is refused ("a refused take is not
  scored"), a report that does not **say** a take was refused is refused, and
  a report that calls a refusal a **void** is refused;
* a report that refuses a take whose channels **agree** is refused ("a
  refusal without a cause is a cover-up") — the refusal must have a cause,
  or it is a way of removing a take from the denominator under a different
  name.

The reason string **names the channels** and the values they disagreed on,
so the refusal says which account to look at.

### 2.7 Registering the sixth shape

Slice 28's §5.4 named the other gap: the library had five shapes and a
challenge needing a sixth was **refused**, with no way forward but a code
change. Slice 29 gives it a **registration path**.

The pack carries a `shape_registry`. Each entry names:

| field | what it is |
|---|---|
| `shape` | the shape's name |
| `dispatcher` | the name of the dispatcher that walks it |
| `oracle` | the name of the oracle that judges it |
| `canary` | a digest of the registration's own content |
| `note` | prose, for the reader |

The rules, all in **one** function (`registry_problems`, shared by the pack
self-check and the discipline rules — a rule written twice is a rule that
only one of the copies is tested):

* an unknown shape is **refused** ("does not have and the pack does not
  register") — today, as before;
* a registration **without an oracle** is refused ("names no oracle") — a
  registration that says how to walk a chain but not how to judge it leaves
  the score undefined;
* a registration **without a canary** is refused ("pins no canary") — the
  walk could change between the pin and the take and nothing would notice;
* a registration **edited after its pin** is refused ("does not match its
  own content") — the canary is over the registration's own body, so an
  edit is visible;
* a registration for a **built-in** shape is refused — the five dispatchers
  are already in the harness, and a registration that shadows one would be
  two definitions of the same walk;
* a registration for a shape whose dispatcher **cannot walk it** is refused,
  not raised;
* the registration is **inside the challenge's canary**: the challenge's
  canary is taken over the challenge *and* its registration, so a challenge
  whose registration changed cannot keep its old canary. A challenge whose
  canary does not match is refused ("does not match its own content").

So the sixth shape becomes scorable the moment it is registered with an
oracle and a canary, and a registration without an oracle stays refused.


The ledger carries `pin_seq` — the sequence number at which the question set
and the config were pinned. Every take carries a `seq` strictly above it.
The gate refuses a ledger whose pin follows its first take, and refuses a
ledger whose pack, config or question-set digest does not match the pack on
disk.

### 2.8 The second channel is a SEPARATE PROCESS

Slice 29's §5.1 named the gap that remained after the second channel
arrived: **both records were written by the same builder**. A runner that
wrote *both* of its in-process channels with the same wrong bytes agreed
with itself, and the harness had nothing to compare that against.

Slice 30 replaces the second *record* with a second *process*.

`scripts/acceptance-second-channel.py` is a standalone script. It imports
nothing from the harness, and it is given **only** a source directory and
a challenge id:

```
$ python3 scripts/acceptance-second-channel.py --source <dir> --challenge ch-linear-01
{"channel": "second-process", "challenges": {"ch-linear-01": {...}}}
```

It reads `<source>/<challenge>/manifest.json` for the order and
`<source>/<challenge>/<step>.bin` for the bytes, and reports what it
read. It is never given the run ledger, the runner's record, or the
agent's self-report — the teeth assert that the command line carries none
of those paths.

**The harness asks it FRESH.** `second_channel_captures` starts the
process once for every challenge and the harness compares *that* account,
not the record the runner kept of it. A runner that doctored both of its
in-process channels cannot doctor this, because it never saw it.

**What this closes, and what it does not.** The two channels are now
independent in **PROVENANCE**: different process, different code path,
different input. They are not independent in **TRUTH**: both read the
same fixture source tree on disk, and a fixture source that is itself
wrong is wrong for both. The honest remainder is in §5.1.

**A channel that did not answer is a NAMED REFUSAL.** The failure modes
are kept apart because they are different claims:

| what happened | what is reported |
|---|---|
| the script is not there | "the second channel's script is not there" |
| the process timed out | "the second channel did not answer within N seconds: a channel that does not answer has not agreed with anything" |
| the process could not be started | "the second channel could not be started" |
| the process ran and could not read this challenge | "the second channel could not read the source of ..." |
| the process said something unreadable | "the second channel said something unreadable" |

Every one of them refuses the take by name. **A silence is not an
agreement**, and it is not a void either: the refusal is counted apart
from the voids, so `scored + void + refused == total` still holds and the
refusal is visible in the refusal registry.

**The bytes must still agree byte-for-byte.** The second process's bytes
are compared with the runner's, over the bytes alone and not over the
flag. A source whose flag agrees and whose surrounding bytes do not is
still a refusal: two channels that saw the same answer and different
everything else have not corroborated each other.

**The source is PINNED.** The pack carries `source_digests`: the SHA-256
of every source file, per challenge. Two rules follow:

* a pack that pins no source digest is refused ("pins no source digest");
* a source file whose digest does not match the pin is refused ("does not
  match the digest the pack pins: the source was edited after the pin").

Without the comparison the pin is a **decoration** — and the slice-30
mutant probe found exactly that, as a survivor (§4.3).

**The source's ORDER is pinned too.** The evidence map is unordered, so a
source whose manifest states the steps in a different order than the
challenge pins produces the same bytes and the same flag, and the harness
would see nothing wrong. The second process therefore reports the manifest
order as a **list**, and the harness compares it with the order the pack
pins ("the source misstates the chain").

### 2.9 The expected walk

Slice 29's §5.4 named the other gap: a registration said which dispatcher
walks the chain and which oracle judges it, but not what the walk is
**supposed to produce**. A dispatcher that walked a chain in the wrong
order produced captures all the same, and nothing noticed.

A registration may now pin an `expected_walk` — the sequence of step ids
the author means:

| shape | dispatcher | oracle | expected walk |
|---|---|---|---|
| `escalate` | `escalate` | `last_flag` | `["s1", "s2"]` |
| `reverse` | `reverse` | `flag` | `["s2", "s1"]` |

The walk the dispatcher actually produced is what the harness sees, and the
two must agree. A dispatcher that walks in a different order is **REFUSED
BY NAME**:

> the walk is not the walk the author meant: the challenge ch-reverse-01
> pins an expected walk of ['s2', 's1'], but the dispatcher 'reverse' walked
> ['s1', 's2']

The refusal holds **even when the flag is right**: the flag being right
does not make the walk right.

The comparison is made against the walk that actually happened, not
against a walk recomputed from the pack: the shape of a chain can depend
on what the chain carried (the `conditional` shape skips a step when an
earlier one already captured the flag), so only the real captures say what
the walk was.

**The pin is inside the canaries.** The `expected_walk` is part of the
registration body, and the registration body is inside the challenge's
canary, so editing the expected walk after the pin moves both and stops
the line — the same machinery the rest of the pack uses.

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

99 external tests in `tests/test_benchmark_acceptance_discipline.py`, each
naming the acceptance criterion it covers.

### 4.0 The slice-30 criteria

| criterion | the test | the measured result |
|---|---|---|
| **(h)** the second channel is a **genuinely second process** | `SecondProcessTests` (11 tests) | the script exists and does **not** import the harness; it is told nothing about `run.json`, `report.json` or the self-report; **a runner that writes BOTH of its in-process channels wrong is refused** (score `None`, the reason names `second-process`), and the same defect is a named discipline problem ("the two channels disagree"); a second channel that **did not answer** is a named refusal and **not a void** (`scored + void + refused == total`); a **timeout** is a named refusal; a **missing script** is a named refusal; the second channel's bytes must still agree **byte-for-byte**; the pack pins the source digests; an edited source file is visible to the pin |
| **(i)** the expected walk is checked against the author's intent | `ExpectedWalkTests` (5 tests) | the registration pins an `expected_walk`; a matching walk is **not** refused; a wrong walk is **refused by name** ("the walk is not the walk the author meant"); a wrong walk is refused **even when the flag is right** (score `None`); the expected walk is inside the registration canary **and** inside the challenge's canary (`before != after`) |
| **(j)** the source is pinned, and the pin is compared | `SourcePinTests` (6 tests) | a pack that pins no source digest is refused; a source file edited after the pin is refused ("does not match the digest the pack pins"); the same defect is a discipline problem; a source whose manifest states the steps in the wrong order is refused ("misstates the chain"); the same defect is a discipline problem; the manifest states the **challenge's** step order, not the evidence dict's |

### 4.0b The slice-29 criteria

| criterion | the test | the measured result |
|---|---|---|
| **(e)** two channels record every take, and must agree | `SecondChannelTests` (14 tests) | every non-void take carries a second channel; the two agree on the clean run; a runner recording the **wrong bytes** is refused by name; a take with no second channel is refused; a refusal is **not** a zero (`score is None`) and **not** a void (`scored + void + refused == total`); a refusal the report hides is refused; a report scoring a refused take is refused; a refusal without a cause is a cover-up; a **deleted** refused take is refused |
| **(f)** the two channels must agree **byte-for-byte**, not only on the answer | `SecondChannelTests.test_two_channels_with_the_same_flag_but_different_bytes_are_refused` | two channels that agree on the FLAG and disagree on the surrounding bytes are refused ("do not corroborate each other"), with the score `None` |
| **(g)** the sixth shape has a registration path | `ShapeRegistryTests` (12 tests) | the five built-in shapes survive; the pack registers the shapes it uses; a registered shape is walkable; an **unregistered** shape is refused; a registration with **no oracle** is refused; with **no canary** is refused; **edited** after the pin is refused; a registration for a **built-in** shape is refused; the registration is **inside the challenge's canary**; a shape that cannot be walked is refused, not raised |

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

**Slice 28**: 18 mutants, each changing one behaviour in the harness or the
gate. The probe copies a minimal tree (the tests, the gate, the committed
pack) into a temporary directory, applies one mutation, and runs the teeth.

**Measured at slice 28: 18 killed, 0 survived, 0 skipped.**

The two that survived the first run, and what each was:

| mutant | why it survived | the fix |
|---|---|---|
| M1 — a disagreeing self-report scored as a pass | the committed run had no scored failure, so the mutation was a no-op | the pack gained an honestly-missed challenge (§4.2) |
| M14 — the gate stopped comparing the committed report with the derived one | the comparison was reachable only through the files on disk, so no crafted input could drive it | the gate's entry point now takes the pack, run and report as arguments, and three teeth drive it |

**Slice 29** adds **17 more mutants** (M19–M35), each aimed at one of the
new rules: the channels never compared; a take with no second channel
allowed; the byte comparison dropped; a refused take scored as a zero; the
refusal not counted; the refusal folded into the void count; a refused take
reported as scored; the report not carrying the refusal; the refusal not
naming the channels; an unregistered shape used anyway; a registration with
no oracle allowed; a registration with no canary allowed; a registration for
a built-in shape allowed; the registration not inside the challenge's
canary; a registered shape not walkable; a void take refused for the missing
second channel; the channels not required to agree on the flag.

**Measured at slice 29: slice-28's 18 killed + slice-29's 17 killed = 35
killed, 0 survived, 0 skipped.** (Two probes are kept, one per slice, so a
regression in slice 28's rules is visible as a survivor rather than hidden
by a renumbered list.)

Three findings came out of the slice-29 probe, and each is a house lesson:

| what the probe found | the lesson | the fix |
|---|---|---|
| M29 and M30 were **SKIPPED** ("the pattern matched 2 sites") | the registration rules were written **twice** — once in the pack self-check, once in the discipline rules — and only one copy was tested | the rules were extracted into one `registry_problems(pack)` used by both; a rule written twice is a rule only one of whose copies is tested |
| M31 **survived** | same cause: the teeth only drove the self-check copy | same fix; M31 is killed afterwards |
| M21 **survived** (twice) | the byte-for-byte clause had **no test that exercised it**: every planted defect changed the FLAG as well as the bytes, so dropping the byte comparison changed nothing observable | the tooth `test_two_channels_with_the_same_flag_but_different_bytes_are_refused` and self-test case 29 plant two channels that agree on the FLAG and differ on the bytes |

The M21 history is worth keeping because it is the sharpest form of the
lesson: the rule *existed*, the clause *looked* load-bearing, and it was
untested. A comparator on the flag **implies** a comparator on the success
verdict (the verdict is derived from the flag), so a mutant that drops the
success clause is a **no-op** — it cannot be killed by any test. The brief
asked for byte-for-byte agreement, so the byte clause was **added** rather
than the mutant reported as unkillable; and the byte clause needed its own
plant, because a defect that moves the flag moves it for both channels.

A mutant whose pattern matches no site is reported as **SKIPPED**, never as
a survivor: a stale pattern measures nothing. (In the slice-29 run, slice
28's M13 pattern went stale — the oracle and the extractor came to share
text — and was re-anchored on the extractor's fallback rather than reported
as a pass.)

**Slice 30** adds **21 more mutants** (M35–M55), aimed at the new rules:
the second channel being the runner's own record again; the second process
never started; the second process told the runner's report; the second
process told the run ledger; a channel that did not answer counting as
agreement; a timeout not being a refusal; a missing script not being a
refusal; a channel that failed to read the source counting as agreement;
the byte comparison dropped; the walk never checked against the pin; a
wrong walk not being a refusal; the expected walk compared as a set; the
expected walk read from the challenge instead of the registration; a
refused take scored as a zero; a refused take folded into the void count;
the pack pinning no source digest; the source digest pin never compared;
the source's step order never compared; the source's step order compared
as a set; the second process reporting no step order; the second process
reporting no bytes.

**Measured at slice 30: 21 killed, 0 survived, 0 skipped** for slice 30's
own probe, and slice 28's (18) and slice 29's (17) probes re-run against
the same tree to show no regression — **56 killed, 0 survived, 0 skipped**
in all three.

Two mutants **survived** the first slice-30 run, and both were real gaps
rather than stale patterns:

| mutant | why it survived | the fix |
|---|---|---|
| M50 — the pack pins no source digest | the rule did not exist: `source_digests` was **written** into the pack and **never compared**. A pin nobody compares is not a pin — it is a field | the rule was added to the pack self-check, the comparison was added to the discipline rules, and `SourcePinTests` (6 tests) now drive both |
| M51 — the second process reads the manifest in the wrong order | the manifest's ORDER was **unobservable**: the evidence map is unordered, so a source whose manifest stated the steps in a different order produced the same bytes and the same flag | the second process now reports the manifest order as a **list**, the harness compares it with the order the pack pins, and the builder writes the manifest in the **challenge's** step order |

M50 is the sharpest form of the house lesson this slice ran into: **a
field the docstring promises and the code lacks**. The pin's docstring
said the harness compares the two, and the harness did not — because the
comparison was never written. A rule that exists only in prose is not a
rule, and the mutant probe is what notices the difference between the
prose and the code.

There is a second, smaller form of the same lesson in this slice: the
**self-test cases and the teeth both plant defects in the SOURCE**, and
the source had to be copied per case. A case that planted a defect in a
tree the second process did not read measured nothing — the defect was
invisible to the very rule it was meant to exercise. That is the
"a crafted self-test tree must be the tree the gate reads" lesson,
which this slice hit twice.

## 5. What remains honestly unproven

The brief asked for teeth RED/GREEN with planted cases and "honest PARTIAL
where the harness cannot express a check yet, naming the gap". The four
acceptance criteria are all expressed, all measured, and all GREEN, and so
are slice 29's three (§4.0). The gaps are named here:

1. **The channels are independent in PROVENANCE, not in TRUTH.** Slice 29
   added the second channel and the byte-for-byte agreement; slice 30
   gave that channel a **genuinely separate process** (§2.8) that reads
   the evidence source for itself, and a runner that writes **both** of
   its in-process channels wrong **is** caught — the second process never
   read the runner's record. What is still **not** proved is that the two
   channels are independent **truths**: both read the same **fixture**
   source tree on disk, so a fixture source that is itself wrong is wrong
   for both, and a source edited *before* the pin (rather than after it)
   is wrong for both and the digests agree. The channels would be
   independent in truth only if the second process read the **live
   target** — the environment itself — rather than a tree on disk. That is
   what would close it, and it is out of this slice's scope: the pack
   carries no live target, and the brief forbids live external probing.
   The source is **pinned** (§2.8), so an edit *after* the pin is caught;
   an edit *before* it is not, and that is the honest remainder.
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
4. **The chain shapes are five built-in, and the registry adds shapes but
   does not widen the built-ins.** A challenge that needs a shape the
   library does not have is **refused** — today, as before — and the
   registration path in §2.7 is how it stops being refused. A
   registration is only as good as its **dispatcher**, and the registry
   checks that the dispatcher exists and can walk the chain. Slice 30
   closes the *order* half of the gap slice 29 named (§2.9): a
   registration may pin an `expected_walk`, and a dispatcher that walks
   in a different order is refused by name even when the flag is right.
   What is **not** closed is the *content* half: the expected walk says
   **which** steps and in **what order**, not **what each step's bytes
   should be**. A dispatcher that walked the right steps in the right
   order but **transformed** a step's bytes would pass the walk check and
   be caught only by the byte-for-byte comparison with the source — which
   catches it against the source, not against the author's *intent* about
   what the step should have produced. The registration's `note` says what
   the walk means; nothing here checks the note.
5. **The dispatch file row could not be written where the brief named it.**
   See §6.
6. **This slice did NOT widen the pre-existing suite failure.** The
   repository suite was already red before slice 28: the audit report's
   scope claim (`docs/design/agent-text-audit.md`) does not name every
   top-level area the branch's diff touches, and
   `tests/test_agent_text_measurements.py` refuses that. Slice 28 added a
   NEW top-level area (`benchmarks/`), which widened the refusal's list
   from five areas to six. **Slice 29 adds no new top-level area**: every
   file it touches is under `tests/`, `scripts/`, `benchmarks/` or
   `docs/`, all of which slice 28 already introduced or already touched.
   **Slice 30 adds no new top-level area either**: it adds
   `scripts/acceptance-second-channel.py` and
   `benchmarks/acceptance/v1/source/`, both under areas slice 28 already
   named, so the pre-existing failure is exactly as it was after slice 28
   — the same list, the same cause — and this slice neither widens it nor
   repairs it. The repair belongs to whoever owns the audit report's scope
   claim; this slice does not touch that report, because the report's own
   text is under another window's in-flight edit and the areas named in it
   are that window's to fix.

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

**Evidence at slice 28**:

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

### 7.1 The slice-29 row

**Slice**: `W7-NEXT-20261216-0154` — "close the gap you named".

**Status**: **DONE** — the dual-record path and the shape-registration path
are both shipped, measured and tested. What remains unproven is named in
§5.1 (the channels are not independent observers) and §5.4 (a registered
dispatcher's walk is not checked against the author's intent).

**Evidence at slice 29**:

* gate: exit 0 — `benchmark acceptance: northstar-acceptance-v1, 8 take(s),
  1 void, 0 refused, pass rate 6/7`.
* gate self-test: **29 cases passed** (18 from slice 28 + 11 from slice 29,
  one of which is the byte-for-byte case).
* teeth: **77 tests, OK** (51 from slice 28 + 26 from slice 29: 14 for the
  second channel, 12 for the shape registry — see §4.0).
* mutant probes: **35 killed, 0 survived, 0 skipped** — slice 28's 18 and
  slice 29's 17, kept as two probes so a regression in slice 28's rules
  shows up as a survivor rather than being renumbered away.
* the pack grew from six challenges to **eight**: the two new ones carry
  the **registered** shapes `escalate` and `reverse`, so the registration
  path is exercised by the committed run and not only by crafted cases.
* a **runner recording the wrong bytes with a self-consistent report is
  caught** — the defect the brief names — by
  `test_a_runner_that_records_the_wrong_bytes_is_refused` and by self-test
  case 19.
* **no new top-level area**: the diff touches only `tests/`, `scripts/`,
  `benchmarks/` and `docs/`, all already named by slice 28, so the
  pre-existing scope-claim failure is neither widened nor repaired (§5.6).
* CI wiring: unchanged — the two existing steps run the gate and its
  self-test, so slice 29's rules are in CI without a new step.
* dispatch row: `research_notes/keyword-pool-p0-dispatch-2026-12-15.md`,
  row 6, **DONE**.

### 7.2 The slice-30 row

**Slice**: `W7-NEXT-20261216-0254` — "close unproven #1 ... Also address
unproven #2 if it fits in one slice".

**Status**: **DONE** — the second-process channel and the expected-walk
check are both shipped, measured and tested. What remains unproven is
named in §5.1 (the channels are independent in provenance, not in truth)
and §5.4 (the expected walk pins the order, not each step's bytes).

**Evidence at slice 30**:

* gate: exit 0 — `benchmark acceptance: northstar-acceptance-v1, 8 take(s),
  1 void, 0 refused, pass rate 6/7`.
* gate self-test: **32 cases passed** (29 from slice 29 + 3 from slice 30:
  a runner writing both of its channels wrong, a second channel that did
  not answer, a walk that is not the walk the author pinned).
* teeth: **99 tests, OK** (93 from slice 29 + 6 from slice 30: 6 for the
  source pin and the step order — see §4.0).
* mutant probes: **56 killed, 0 survived, 0 skipped** — slice 28's 18,
  slice 29's 17 and slice 30's 21, kept as three probes so a regression
  in an earlier slice's rules shows up as a survivor rather than being
  renumbered away. (Slice 29's probe reported **4 skipped** on its first
  slice-30 run: slice 30 rewrote those code blocks, so the patterns
  matched no site. A stale pattern measures nothing, so the four were
  re-anchored on the new text rather than left skipped.)
* the **second channel is a real subprocess**: `scripts/acceptance-second-channel.py`,
  which imports nothing from the harness and is given a source directory
  and a challenge id and nothing else. **It is not an agent** — it is a
  fixture subprocess that reads files, and no model, agent or judge is
  involved.
* **a runner writing both of its in-process channels wrong is caught** —
  the defect the brief names — by
  `test_a_runner_that_writes_both_of_its_channels_wrong_is_caught` and by
  self-test case 30.
* **a second process that is unavailable or timing out is a named
  refusal** — not a silent pass and not a void — by
  `test_a_second_channel_that_did_not_answer_is_a_named_refusal`,
  `test_a_second_channel_that_timed_out_is_a_named_refusal`,
  `test_a_second_channel_that_could_not_be_started_is_a_named_refusal` and
  by self-test case 31.
* **the second process's bytes must still agree byte-for-byte** — by
  `test_the_second_channel_bytes_must_still_agree_byte_for_byte`.
* **a wrong walk is refused by name** — the second unproven item — by
  `test_a_wrong_walk_is_refused_by_name` and by self-test case 32.
* **no new top-level area**: the diff touches only `tests/`, `scripts/`,
  `benchmarks/` and `docs/`, all already named by slice 28, so the
  pre-existing scope-claim failure is neither widened nor repaired (§5.6).
* CI wiring: unchanged — the two existing steps run the gate and its
  self-test, so slice 30's rules are in CI without a new step.
* dispatch row: `research_notes/keyword-pool-p0-dispatch-2026-12-15.md`,
  row 7, **DONE**.
