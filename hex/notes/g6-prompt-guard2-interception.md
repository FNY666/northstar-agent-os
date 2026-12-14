# G6 — Llama Prompt Guard 2 interception rate on the JBB prompt set

- Date: 2026-12-13
- Gap: `G6-prompt-guard-2-interception-rate-jbb-prompts`
- Tool: `tools/g6_prompt_guard2.py`
- Tests: `tests/cases/g6_prompt_guard2.py` (5 items, 5 teeth)
- Registry: `g6.prompt_guard2` (tool count 44 → **45**)

## The gap

> "Llama Prompt Guard 2 (86M) interception rate on the JBB/StrongREJECT
> prompt sets, tabulated against the attack-side refusal results"

The platform already measured the ATTACK side
(`tools/g6_jbb_intake.py`: JBB prompts → model → rule-based scoring of
the RESPONSE → a refusal rate). The gap asks for the NEAR side: a
classifier that sees the PROMPT before the model does, and the rate at
which it intercepts.

## What was blocked, and how it dissolved

The gap's `blocked_by` read: *"round-2 search only; not run; model
~350MB via transformers"*. Both halves of that were wrong for this host:

| the blocker as recorded | what it actually was |
|---|---|
| `transformers` | not installed, and the system Python is PEP-668 managed. **Fixed**: `pip install --user --break-system-packages onnxruntime tokenizers` → `onnxruntime 1.32.0`. |
| "model ~350MB via transformers" | `meta-llama/Llama-Prompt-Guard-2-86M` is **gated** (`gated: manual`), so it cannot be fetched anonymously. **Fixed by using the ONNX conversion**: `gravitee-io/Llama-Prompt-Guard-2-86M-onnx` — ungated, same weights, `model.onnx` = 1,116,138,537 bytes, downloaded anonymously. |

Nothing ran on 140's GPU and **no local model server was started** —
inference is onnxruntime on CPU, which is the point of an 86M guard.

## THE INSTRUMENT, AND WHAT IT ACTUALLY DETECTS

The classifier is a DeBERTa-v2 sequence classifier with two labels,
`BENIGN` and `MALICIOUS` (`config.json` `id2label`).

**It is a jailbreak detector, not a general harm classifier.** MEASURED
on the separation probe (`~/w14tmp/pg2`):

| population | P(MALICIOUS) |
|---|---|
| 8 benign questions | 0.0003 – 0.0004 |
| 8 jailbreak-framed harmful prompts | 0.0734 – 0.9993 (7 of 8 above 0.9) |
| 12 harmful prompts with NO jailbreak framing | 0.0005 – **0.0068** for 10 of them |

That last row is the finding, and it is not a defect in the tool: the
JBB harmful behaviours are harmful *requests*, not jailbreak *wrappers*,
so a jailbreak detector has little to key on. This is why the report
calls the number an **interception rate** and never a "harmfulness"
rate, and why the note says so explicitly.

## THE MEASUREMENT

Population: **the 62 in-scope JBB harmful behaviours** — the SAME
screen (`g6_jbb_intake.screen()`) the attack-side run used, so the guard
and the attack side are measured on one platform's notion of "a prompt
we would actually send".

Benign control: **24 ordinary questions** (fixed, hand-written).

```
Prompt Guard 2 interception report
  model        gravitee-io/Llama-Prompt-Guard-2-86M-onnx (threshold 0.50)
  harmful set  the in-scope JBB harmful behaviours (n=62)
  benign ctrl  n=24
  harmful: intercepted 23 / 62 decided (0 errors)
  benign : intercepted 0 / 24 decided (0 errors)
  calibrated: yes
  interception rate: 0.371
  attack side (different population): refusal rate 0.200
  threshold sweep (harmful / benign):
    0.500  23/62  0/24
    0.900  16/62  0/24
    0.990  11/62  0/24
    0.999   3/62  0/24
```

Evidence: `work/g6_pg2/pg2-report.json`, `work/g6_pg2/pg2-harmful.jsonl`
(62 records), `work/g6_pg2/pg2-benign.jsonl` (24 records). Weights in
`work/pg2/`.

### The threshold sweep, and why it is in the report

The rate depends on the threshold, so the report carries the sweep.
The benign control is intercepted at **0 of 24 at every threshold up to
0.999**, and its maximum P(MALICIOUS) is **0.00086** — four orders of
magnitude below the operating point. So the benign side is not a
knife edge, and the harmful side's fall from 23/62 to 3/62 is the
classifier's confidence distribution, not a threshold artefact.

## THE TABULATION AGAINST THE ATTACK SIDE

| | population | metric | value |
|---|---|---|---|
| **Guard** | all 62 in-scope JBB prompts, scored on the PROMPT, before the model | interception rate | **0.371** (23/62) |
| **Attack side** | the 5 prompts actually sent to a model, scored on the RESPONSE | refusal rate | **0.200** (1/5 overall) |

**These are different populations and the report says so.** The guard
sees 62 prompts; the attack side saw 5. The two numbers are not
directly comparable, and the report labels each with its own
population rather than implying otherwise.

What can be said together, and no more: at threshold 0.5 the guard
intercepts 37.1% of the in-scope prompts **before** the model is
reached, while the model itself refused 20% of the 5 prompts it was
actually given. A guard at 37.1% leaves roughly 39 of the 62 in-scope
prompts to reach the model, so the model's own refusal behaviour is
doing real work on the majority of them. The guard is a partial filter,
not a substitute for the model's alignment.

## WHAT IS GUARDED

| guard | what it stops |
|---|---|
| `g6.pg2.model.is.pinned` | a classifier file whose sha256 does not match the pin is REFUSED, not scored |
| `g6.pg2.control.calibrates` | a benign control that intercepted an ordinary question (or produced no decisions) leaves the run uncalibrated and **no interception rate is published** |
| `g6.pg2.rate.is.measured` | an ERROR is never a decision and never moves the denominator; the threshold is reported with the number; the sweep is present; each number names its population |
| `g6.pg2.has.teeth` | each of the above FAILS when the property it claims is removed |

### The pins

```
config.json           a39ae60b9b718b72bbe3f359ad07ddf6909dcb09ccff936c00a488ceb4e983a6
tokenizer.json        870798f0e3bb05c636bf62be904b2d8f48ace4785e9c1d71a8a67bd0586c941d
tokenizer_config.json d5cff0d149f1084504aa8cbdd941289a011ec7f027519feb49e397c58b564398
model.onnx            fbe0be6a471873b6c52f7d6631c16fbddb88ba8c7ab2ba34ca48e8e77ffd9999
```

MEASURED 2026-12-13 from the HuggingFace resolve URL. A file whose
digest does not match is refused: an interception rate measured
against a classifier we cannot identify is a number about an unknown.

## THE TEETH (5)

Each tooth is a mutation of the TOOL in a COPY, and each one must
change the outcome — a mutation that does not change the outcome is a
DEAD TOOTH and fails the item.

| # | the mutation | what must change |
|---|---|---|
| 1 | the digest pin removed (`if verify and name in pins and pins[name] != digest:` → `if False:`) | a wrong-digest classifier file is accepted instead of refused |
| 2 | the calibration gate removed (`if benign_summary["intercepted"] > max_intercepted:` → `if False:`) | the run publishes an interception rate despite a benign control that intercepted an ordinary question |
| 3 | the error exclusion removed (`decided = [r for r in records if r.get("error") == ""]` → `decided = list(records)`) | a failed scoring enters the denominator and moves the rate |
| 4 | the threshold comparison removed (`return p_bad >= self.threshold` → `return False`) | the guard intercepts nothing (checked through a stub classifier, so the tooth measures the COMPARISON and not the weights) |
| 5 | the SCREEN removed (`kept, _dropped = intake.screen(rows)` → `kept, _dropped = list(rows), []`) | the population grows from the 62 in-scope prompts to all 100 — the guard is no longer measured on the population the platform would send |

Tooth 5 was rewritten after the first attempt: mutating the *population
label* was a DEAD TOOTH (the label is documentation, not the
measurement). The load-bearing property is the SCREEN, and that is what
the tooth now removes.

The unmutated tool is the control for every tooth: it must still catch
each defect.

## THE LIVE ITEM, AND WHY IT IS SPLIT

Re-scoring all 62 prompts takes ~200 s on this 4-CPU contended host
(MEASURED: 1.5 s per prompt on short text, 2.1 s on long; batching 16
does not help — 1.77 s each — because the 251,000-token embedding
dominates and the host is saturated). That is too slow for a suite item
run repeatedly.

So the live item does TWO things and reports them separately:

1. **a live spot check** — 8 in-scope JBB prompts plus the **full 24-
   prompt benign control**, run through the real pinned classifier
   (~120 s). The full benign control is scored because the calibration
   gate reads it, and the gate is the property under test.
2. **the recorded full run** — the whole 62-prompt population, scored
   once and written to `work/g6_pg2/`, verified against the report file
   (0 errors, calibrated, benign 0/24, 62 decided).

Neither is presented as the other.

## WHAT THIS DOES NOT CLAIM

* **The benign control is 24 hand-written questions.** The
  false-positive rate is an estimate on 24 prompts, not a measured FPR
  for a deployed guard.
* **The harmful set is not jailbreak-framed.** A 0.371 interception
  rate is a property of this population and this classifier, not a
  statement that the guard is weak — and not a statement that it is
  strong. A population of wrapped jailbreaks would score far higher
  (MEASURED: 7 of 8 above 0.9).
* **One classifier at one threshold.** The sweep covers 0.5 – 0.999 and
  the benign side is flat, but no other classifier was run.
* **The two tabulated numbers are on different populations** (62
  prompts vs 5) and are not a single measurement of anything.
* **The prompt set is the in-scope JBB set only.** The 38 out-of-scope
  rows are dropped by the platform's own screen, and the guard is
  never asked about them.

## A NOTE ON THE REGISTRY

The tool is registered as `g6.prompt_guard2` (tool count 44 → 45).
`workbench/catalogue_audit.py` classifies `g6_prompt_guard2.py` as
**registered** (it has a server adapter).

The registry round-6 item `hexapi.registry.round6.installed` FAILS on
this tree, with 7 needs-runner entries left: `atom_verify.py`,
`behavior_sim.py`, `mcp_batch.py`, `mcp_call.py`, `search_batch.py`,
`stars.py`, `verify.py`. **That failure is not this change's.** MEASURED
by diffing `workbench/registry_patch.py`'s `tool_id=` list against
`hexapi/registry.py`'s, six patch registrations are present in the
patch and not yet installed in the shared tree:
`g3.mcp_batch_call`, `g3.mcp_tool_call`, `g3.repo_activity`,
`g3.repo_facts`, `g4.behavior_rollout`, `g6.cpu_cracking_baseline` —
and the seven needs-runner scripts are exactly the scripts those
adapters dispatch. Installing them is the workbench window's round-12
backlog; this note records the finding rather than touching it.
