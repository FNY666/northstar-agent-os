# G6 — the CTEM loop engine

**Gap:** `G6-ctem-loop-engine`
> CTEM loop engine: work runs as a Scope-Discover-Prioritize-Validate-
> Mobilize state machine, not one-off scans

**Status:** CLOSED — verified by `g6.ctem.engine.is.a.state.machine` (and
the other three `g6.ctem.engine.*` items).

## What it is

One-off scans are the failure mode this exists to replace. A scan runs,
its output is read, and the next thing is chosen by whatever was read
most recently. Nothing records that a scan was *already* run, so it runs
again; nothing records that its result was *already* judged, so it is
judged again; and the work has no state, so a run that stops halfway
leaves no trace of where it stopped.

- `tools/g6_ctem_engine.py` — the engine (importable and CLI).
- `tests/cases/g6_ctem_engine.py` — four items.
- `hexapi/registry.py` — `g6.ctem_engine`, the API surface (21 tools now).
- `tests/cases/hex_api.py` — `hexapi.g6.ctem.engine.runs`: the engine
  really runs through the API and the report shows the stages in order.

## The five stages, and what each one guards

| stage | produces | its own guard |
|---|---|---|
| SCOPE | the assets in play | the scope must name at least one asset; an asset that is both in and out of scope is a contradiction and is refused |
| DISCOVER | candidates | every candidate must carry the evidence it was found from — a candidate with no evidence is a guess |
| PRIORITIZE | an ordered queue | the order must be **recomputable** from the candidates' own scores |
| VALIDATE | three-state verdicts | a verdict must name the check that produced it |
| MOBILIZE | actions | an action may only exist for a **VALIDATED** finding |

The transitions are **earned**: a stage is unlocked only by the receipt of
the stage before it, and every receipt says *why* it was allowed to run.

## The three states are not symmetric

`VALIDATED` and `REJECTED` are facts. `UNDETERMINED` is the absence of a
fact, and it is **not** a soft "validated": it mobilises nothing. An
action raised on an `UNDETERMINED` finding is a guess wearing a badge,
so the engine refuses it and records the refusal with its reason.

## The order guard is the whole prefix, not the immediate predecessor

The order check looks at **every** stage before this one, not just the
one immediately before it. That is not a nicety:

> **MEASURED 2026-12-11.** The guard checked only `STAGES[idx-1]`, so a
> state with `SCOPE` and `PRIORITIZE` receipts but **no `DISCOVER`**
> still unlocked `VALIDATE`. The order was a suggestion, not a rule.
> The teeth test caught it — the control's refusal did not name the
> stage that was skipped.

## The loop is a loop

The engine feeds its actions back as the next scope: the next iteration
scopes to the assets the actions touch, and the candidates that no longer
touch those assets fall out. The scope signature is taken from the scope
*input* — so it is known before the iteration runs, and not only after —
and the report says how many iterations it took and whether the scope
stopped changing (`converged`).

**A run that stops at the iteration limit must leave the state saying
where it got to.** The narrowing is therefore *prepared* at the end of an
iteration and *applied* at the start of the next one, so the last
iteration's outputs survive in the state.

## Teeth

`g6.ctem.engine.has.teeth` mutates a **copy** of the tool (never the
shared tree) four ways and shows each stops working, while the unmutated
engine catches all four:

| mutation | the unmutated engine | the mutated copy |
|---|---|---|
| the ORDER guard removed | a stage whose predecessor never ran is refused, and the refusal names the skipped stage | the stage is allowed to run out of order |
| the EVIDENCE guard removed | a candidate with no evidence is refused | the guess becomes a candidate |
| the ORDER-DERIVATION removed | the queue is recomputable from the candidates' scores | the queue is the input order — a hand-written queue |
| the three-state guard removed | an `UNDETERMINED` finding mobilises nothing | it raises an action |

The order-guard mutation is deliberately asked as the *question the
guard answers* (`can_run`), on a state where every output the stage
wants is present and only the **order** is broken — so the test measures
the order and not the stage's own second check.

## What else was measured while building it

- The scope's own guard caught a contradiction the engine did not
  report: an asset listed as both in and out of scope. A contradiction
  silently dropped is a contradiction nobody sees.
- The adapter wrote the JSON parameter **strings** verbatim into the
  input files, so the tool read a JSON *string* where it expected an
  object (`ValueError`). A parameter that is JSON must be **parsed**, not
  copied.
- The report's per-iteration outputs were being cleared at the end of
  each iteration, so a run that stopped at the iteration limit left the
  state saying nothing about where it got to — the exact failure the
  gap is about.
