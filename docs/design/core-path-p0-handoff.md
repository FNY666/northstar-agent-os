# P0 handoff: the two findings that Phase 0 does not admit yet

**Area:** core-path isolation and the revocation protocol.
**Status:** open, and *deliberately* unfixed.
**Findings:** P0-1 (lease fencing), P0-2 (revocation at admission only).
**Full report:** [`core-path-isolation-revocation-audit.md`](core-path-isolation-revocation-audit.md).

## Why this note exists

Both findings are **P0**, and both are **not implemented** — deliberately.
Phase 0 is **DO-NOT-ADMIT** pending the specification freeze (the ChatGPT
advisor's ruling, with the 17 hard gates). The mechanism questions these
findings turn on — *where* a revocation is enforced, and *what* an
admission record proves — are exactly the questions the freeze has not
settled. Fixing them now would decide those questions by accident, in
code, which is the failure the freeze exists to prevent.

So this note carries them instead: what each finding is, the evidence that
it is real, and which gate blocks the fix. A finding that is only in a
report can be lost when the report is superseded; a finding with a named
gate and a live probe is harder to lose.

## P0-1 — Lease fencing prevents the stale *write*, not the stale *effect*

**Where:** `components/northstar-durable-run/runner.py` — `DurableRunner.execute`
runs `plan.action(action_key)` (`:1092`), checks `_check_fence(owner_id)`
**after** it returns (`:1104`), and only then appends `step.finished`
(`:1106`).

**The gap.** The fence proves the holder is still current *before the
receipt lands*. The action's irreversible effect has already happened by
then. Two workers can both apply an effect for the same step: the ledger
is correct about *who recorded what* and says nothing about *who applied
what*.

**Probe evidence** (`scripts/audit-probes/fence_effect_probe.py`, read-only
against the tree; re-run 2026-12-13, still reproducing):

```
fence raised          : FencingError
step.finished landed  : False
history               : ['run.created', 'run.started', 'step.planned', 'step.started']
EFFECT SURVIVED TAKEOVER: True -> EFFECT APPLIED BY worker-a

VERDICT: the stale holder's effect is still in the world after the fence refused its write.
```

The probe's own control matters: the repository's existing test,
`test_stolen_lease_refuses_the_stale_write_and_raises_fencing`, proves
exactly what the probe shows — `step.finished` does not land — and asserts
nothing about the effect, because the effect already ran. Read on its own,
that test reads as if the guarantee were held.

**Which Phase 0 gate blocks the fix.** The fix has to move the fence to
the *effect boundary*: the action must present the fencing token to
whatever performs the effect, and the effect's owner must validate it at
commit. Which mechanism can do that is **G1** (the F1 mechanism decision —
`ATOMIC_AT_OPERATION` vs `ORDERED_FENCE_BOUNDED` vs `SIGNED_EXPIRY` vs
`NONE`), and the record of *which* mechanism applied an effect is **G3**
(the admission-record schema: `nonce`, `operation_hash`, `expires_at`).
Implementing a fix before G1 is settled would pick a mechanism by
accident — the exact "Phase 0 as F1 smuggling" attack the admission review
names as **A1**. **G3** is additionally blocked on the open question of
whether single-use is defined at *warrant issuance* or at *admission
consumption*, which the review flags as unverifiable from the current
context.

## P0-2 — Revocation is checked at admission only; a scope revoked mid-effect is not enforced

**Where:** `components/northstar-agent-runtime/governed_action_runner.py` —
the deny dispatcher is consulted once, at `:452-454`, inside the gate
phase; the executor is then invoked at `:642` (**outside** the lock) with no
revocation check between the check and the effect. The scope-qualifier
check (`_check_scope`) is in the same place, and is likewise a single
admission-time read.

**The gap.** The protocol's claim — that a revoked scope is denied *at the
operation* — is not what the code does. The code's own claim is weaker and
true: *"every dispatch consults the sealed deny … before the gate decides,
so a revoked scope never reaches the gate"* (`components/northstar-agent-runtime/loop.py:256-262`).
A host that revokes a scope mid-run has stopped *new admissions* of that
scope; an effect already in flight completes, and nothing in the sealed
ledger distinguishes "ran under a valid grant" from "ran under a grant
revoked 200 ms earlier". Both are recorded as `outcome="executed"`.

**Probe evidence** (`scripts/audit-probes/revocation_effect_probe.py`,
read-only against the tree; re-run 2026-12-13, still reproducing):

```
admission result   : executed
revocation landed  : True
effect completed   : True

VERDICT: the scope was revoked while the effect is in flight, and the
         effect ran to completion anyway.  Revocation is checked at
         ADMISSION only; there is no check at the operation.
```

The probe's control: with the tool *not* in the gate's allow-list, the
dispatch is blocked at `authorize` and the effect never runs. So the
blocking the probe observes is the permission gate's, not the revocation's
— the revocation changes nothing about an admitted effect.

**Which Phase 0 gate blocks the fix.** The fix has to make the *effect*
observe the revocation: either the effect's adapter shares a lock or lease
with the revocation and validates at commit, or admission is declared the
linearization point and the user-facing guarantee is restated as "an
admitted effect may complete". Choosing between those is a decision about
where revocation is linearized — which is **G1** again (the F1 mechanism
decision, at the *operation*), with the record of the revocation's epoch
beside the effect being **G3**. The **G2** reason-code taxonomy is also in
the path: an effect refused at commit needs a *reason code* that
distinguishes "revoked mid-effect" from "expired", "epoch invalid" and
"replay", and the taxonomy is not yet frozen.

## Why the probes are not a fix

Both probes are **read-only against the tree** and write only into a
temporary directory. They can be run against a checkout directly:

```bash
python3 scripts/audit-probes/fence_effect_probe.py
python3 scripts/audit-probes/revocation_effect_probe.py
```

They are *evidence*, not a patch. A probe that fixes the thing it probes
would stop being a probe: it would become an assertion that the bug is
gone, and it would be unable to distinguish "fixed" from "the probe no
longer reaches the path".

## What would close each finding

**P0-1.** The fence must be checked at the effect boundary, not after it:
the action presents the fencing token to whatever performs the effect, and
the effect's owner validates it at commit. For effects that cannot be
rolled back, the design needs the "effect happened, receipt did not" case
answered explicitly — queryable / idempotent / irreversible-unknown — the
way `tool_ledger.py` already classifies its own three-state reconcile.

**P0-2.** Either (a) admission is declared the linearization point and the
user-facing guarantee is restated as "an admitted effect may complete",
with the revocation's epoch recorded next to the effect so a reviewer can
tell the two apart; or (b) the adapter that performs the effect owns it,
shares a lock/lease with the revocation, and validates at commit.

Both options are decisions, not implementations. That is why they wait.

## Status and owners

| Finding | Status | Blocked on | Owner when unblocked |
|---|---|---|---|
| P0-1 lease fencing | open, probe reproduces | G1 (mechanism), G3 (admission record) | the durable-run / effect-boundary slice |
| P0-2 revocation at admission | open, probe reproduces | G1 (mechanism), G2 (reason codes), G3 (record) | the revocation-protocol slice |

**No fix is implemented for either.** Nothing in this note changes the
runtime's behaviour: the probes are read-only, and the code paths they
exercise are untouched. The only behaviour change on this branch is
**P1-4** (the `shell=True` removal in `long_horizon.py`), which is a
separate finding, in a separate module, with no bearing on either P0.

## What changed on this branch

* `components/northstar-agent-runtime/long_horizon.py` — **P1-4 fixed**:
  both `shell=True` sites replaced with argv-form execution; a declared
  command is now an argv line, not a shell script.
* `components/northstar-agent-runtime/tests/test_long_horizon_shell_free.py`
  — the teeth for P1-4 (a source-level guard against `shell=True`, and a
  behavioural test that a metacharacter payload does not run).
* `components/northstar-agent-runtime/tests/test_long_horizon.py` — the
  migrated commands.
* This note — the P0 handoff.
