# Proposal-to-commit witness and the transitive-closure binding gate

Marker: W12-P0POOL-20261215-2045 · keyword-pool P0-1 (2026-12-15 18:31)
· aligns with advisor q5 G3 FAIL.

## The slice

A `tool_use` block is a proposal. It is data that arrived from a model,
and in this runtime it may only ever become a **non-effective candidate
act**: a description of an act with no effect behind it. Qualification
issues a **single-use witness** bound to the canonical action plus the
**authorisation-state projection**. At commit the trusted sink recomputes
the projection and consumes the witness exactly once.

The authorisation binds the **transitive-closure root** — a typed graph of
files, packages, tools, models and services — plus an effect ceiling, a
purpose, a validity window and epochs, and it is re-bound at operation
time. Schema-valid parameters are not capability.

## What was built

`components/northstar-agent-runtime/proposal_witness.py` (new, shipped).

| Element | What it is |
|---|---|
| `ClosureNode` / `ClosureGraph` / `ClosureRegistry` | The typed closure: `file`, `package`, `tool`, `model`, `service`. A node carries a **deployment digest**, so two deployments behind one name are two nodes. The graph's digest covers the whole reachable set. |
| `Action` / `CandidateAct` / `candidate_from_tool_use` | The canonical action and the non-effective candidate act. Reading a `tool_use` block touches no sink. |
| `Authorisation` / `Authority` / `Projection` | The grant (closure root, effect ceiling, purpose, validity, epoch, constraints) and the **live** authority state (grants, revocations, policy epoch, policy digest). |
| `Witness` / `WitnessLedger` | The single-use binding and its bookkeeping. |
| `qualify()` | Issues a witness, or refuses with a reason from the closed vocabulary. |
| `TrustedSink.commit()` | The only path to an effect: recompute the projection, compare, consume once. |
| `WitnessGate` | The adapter for a pipeline that already has a candidate-validation point and an effect sink. |

The refusal vocabulary is closed (`REFUSAL_REASONS`): `no such grant`,
`grant revoked`, `authorisation state changed`, `policy changed`, `grant
changed`, `validity window changed`, `closure drifted`, `effect not within
the ceiling`, `purpose does not match the grant`, `tool is not in the
authorised closure`, `grant is not yet valid`, `grant has expired`,
`witness has expired`, `witness already consumed`, `action does not match
the witness`, `closure could not be computed`, `malformed witness or
action`.

## The design decisions that were not obvious

### The single-use point is consumption at commit, not issuance

A witness is consumed by the first commit **attempt**, and the attempt is
consumed whether or not the commit succeeds.

The reason is the revocation case. If the state changed between proposal
and commit, the witness must not be retryable against the new state. If
consumption happened on success only, a refused commit would leave the
witness alive, and a caller could retry it after the authority changed
its mind — which is precisely the hole the slice names.

The cost is honest and recorded: a caller who mistypes the action burns
the witness, and a caller must qualify again. The benefit is that
"consumed exactly once" has one unambiguous meaning, and it is the
meaning the acceptance case (d) asks for.

This is also why the module claims **"at most once per witness"** and
**not** "exactly once". A sink that performs the effect and then raises
is a sink whose effect happened; the module reports the failure and does
not re-offer the witness. See `SinkFailureTests`.

### Binding to the closure digest, not to a name

The witness binds `closure_digest` — the digest of the whole reachable
set from the grant's closure root — not the root's *name*.

This is what makes acceptance case (c) work. A service registered under
the same URL, redeployed with different content, has:

* the same node **name** — `https://api.example/v1`;
* a different node **digest** — `sha256:svc-2`;
* therefore a different **closure digest** — the root's digest covers its
  children recursively.

A gate that bound the name would have let the redeployment inherit the
authorisation granted to the previous deployment. The tooth
`test_binding_to_the_name_would_not_have_refused_the_drift` asserts the
counterfactual directly: the names are equal, the closure digests are
not.

The closure digest is checked **separately** from the projection digest,
and it is checked **first**. It is a different failure with a different
cause — the deployment changed, not the authority — and it is the failure
that fires when the closure root itself is unchanged.

### Schema-valid parameters are not capability

Qualification checks the **authorisation**, not the parameter shape. The
requested tool must be inside the authorised closure, the requested effect
class must be inside the effect ceiling, and the purpose must be the
grant's purpose.

A perfectly well-formed request for a tool the closure does not contain is
refused (`REASON_TOOL_NOT_IN_CLOSURE`). The parameters are canonicalised
into the action digest, so a parameter change produces a different action
and a different witness — but parameter validity is never what makes an
action authorised.

### One check per field — the mutant harness forced this

This is the part the mutant harness changed, and it is worth stating
plainly because the first design was wrong.

**The first design compared the projection's *digest*.** That is one
check standing in for ten, and it has two bad properties:

1. A refusal could only say "the state changed", never *what* changed.
   That is the "ambiguous verdict is not a label" failure: the reader
   cannot act on it.
2. A mutant that removed the digest comparison survived, because the
   digest was the only check.

**The second design put the named field checks before the digest
comparison.** Six of the mutants then survived, because the digest
comparison — still covering every field — caught the change first with
the generic reason. The named checks were **unreachable code**.

**The third design gives each field to exactly one check.** The witness
carries the field it was issued under; the live projection carries the
field in force now; each pair is compared on its own. The projection's
digest was then narrowed to cover **only the fields no named check owns**
— the authority's own `constraints` — so it is a backstop rather than a
shadow of the named checks.

The property this buys: **a field covered twice is a field whose check
cannot be tested.** A mutant removing either copy survives, because the
other still refuses. With one owner per field, every check is
load-bearing, and the mutant table says so.

The harness also found two **dead branches in my own code** (the
action-level ceiling and purpose checks at commit). They were removed
rather than kept as decoration: the action digest comparison already
proves the action is the one that was qualified, and qualification
refused an effect outside the ceiling. A branch that cannot be reached
is a claim with nothing behind it.

### One rule, one label

Every refusal between proposal and commit names its cause:

| Change between proposal and commit | Reason |
|---|---|
| the grant was revoked | `grant revoked` |
| the policy epoch moved | `policy changed` |
| the policy digest moved | `policy changed` |
| the grant's epoch moved | `grant changed` |
| the grant's validity window moved | `validity window changed` |
| the ceiling narrowed | `effect not within the ceiling` |
| the purpose changed | `purpose does not match the grant` |
| a constraint the gate does not model changed | `authorisation state changed` |
| the deployment drifted | `closure drifted` |

The tooth `test_every_between_proposal_and_commit_refusal_names_its_cause`
asserts that the named cases do **not** collapse into the generic
`authorisation state changed`.

## The teeth

`components/northstar-agent-runtime/tests/test_proposal_witness.py` — 52
tests, all **behavioural**: every acceptance case counts the calls the
fake sink recorded.

### Acceptance cases

| Case | Tooth | What it asserts |
|---|---|---|
| (a) revocation or policy change between proposal and commit is refused at commit | `test_a_revocation_between_proposal_and_commit_is_refused_at_commit`, `test_a_policy_epoch_change_...`, `test_a_policy_digest_change_...`, `test_a_narrowed_effect_ceiling_...`, `test_a_changed_purpose_...`, `test_a_changed_grant_epoch_...`, `test_a_narrowed_validity_window_...`, `test_a_widened_validity_window_...`, `test_a_changed_grant_constraint_...` | `outcome.executed` is False, the reason names the cause, and `fixture.calls == []` |
| (b) witness replay refused | `test_a_second_commit_with_the_same_witness_is_refused`, `test_a_replayed_witness_is_refused_even_after_a_successful_commit`, `test_a_witness_consumed_by_a_failed_sink_is_not_reusable` | the second commit does not execute; the sink recorded one call |
| (c) same name/URL with deployment drift refused | `test_a_redeployment_of_the_service_is_refused`, `test_a_redeployment_of_the_root_package_is_refused`, `test_a_redeployment_of_a_nested_file_is_refused`, `test_binding_to_the_name_would_not_have_refused_the_drift` | `closure drifted`, zero sink calls, and the counterfactual that a name-binding gate would have let it through |
| (d) clean proposal-to-commit passes exactly once; the second commit is refused | `test_a_clean_commit_executes_the_effect_exactly_once`, `test_a_second_commit_with_the_same_witness_is_refused` | one sink call, the second attempt refused |

Plus: the candidate act touches no sink
(`test_reading_a_tool_use_block_creates_a_candidate_and_touches_no_sink`),
schema-valid parameters are not capability
(`test_schema_valid_parameters_are_not_capability`), and wrong or empty
input returns a refusal without a traceback
(`MalformedInputTests`).

### RED before, GREEN after

The pre-fix module was the same module with three checks removed — the
closure-digest comparison, the state-digest comparison, and the replay
guard. It is the shape a naive implementation has: bind by name, do not
re-read the authority, and let the idempotency ledger be the only guard.

```
$ PYTHONPATH=<naive> python3 -m unittest test_proposal_witness
FAIL: test_a_redeployment_of_the_service_is_refused
FAIL: test_a_redeployment_of_the_root_package_is_refused
FAIL: test_a_redeployment_of_a_nested_file_is_refused
FAIL: test_a_revoked_witness_cannot_be_retried_against_the_new_state
FAIL: test_a_replayed_witness_is_refused_even_after_a_successful_commit
FAIL: test_a_second_commit_with_the_same_witness_is_refused
FAIL: test_a_witness_consumed_by_a_failed_sink_is_not_reusable
FAIL: test_a_changed_grant_constraint_is_refused_by_the_state_digest
Ran 52 tests — FAILED (failures=8)

$ python3 -m unittest discover -s tests -p 'test_proposal_witness.py'
Ran 52 tests — OK
```

Each failure names the hole it exposes: three drift cases, three replay
cases, one retry-after-revocation, one state-change case.

### The component suite, before and after

The runtime component suite is the whole slice's blast radius, because
the slice ships a module into the installed surface and the runtime
keeps ratchets on that surface's size.

| | Count | Failures |
|---|---|---|
| baseline (before the change) | `Ran 21709 tests` | **15** |
| after (fresh worktree at the final HEAD) | `Ran 21709 tests` | **3** |

The **12** failures the baseline had and the after-run does not are this
slice's own doing, and they are all of one kind: a module that is on
disk but not in `runtime_registration.py` is a gap the
`registration_closure` gate exists to report, and the installed-surface
ratchets in three separate test files pin a number that the new module
moved. The slice registered the module and re-measured the ratchets
(1614 → 1615 flat, 1637 → 1638 installed).

The **3** failures that remain are the r8 referee-attribution tests, and
they are **not** this slice's: the same three fail at the pre-slice HEAD
`519d7ce3` in a clean tree. They are about other slices' manifests
(`agent-authorization-boundary`, `bughunter-finding-gate`,
`compaction-loss-bench`, `completion-proof`,
`constraint-survival-registry`, `memory-provenance-axis`,
`northstar-expand-search`, `refusal-hold-chain-close`,
`state-transfer-audit`) whose commits live on other branches.

### Mutants

23 named mutants, each a seeded defect in the module. **21 live mutants:
21/21 killed.** The module was restored byte-for-byte afterwards
(`PRISTINE: PASS` / `RESTORED: PASS` in the harness output).

Two entries (M6, M7 — the action-level ceiling and purpose checks at
commit) are **obsolete anchors**: the branches they targeted were
*removed from the module* when the harness showed they were dead code.
They are reported as obsolete, not as survivors, because a mutant whose
anchor no longer exists cannot be killed and its absence says nothing
about the teeth.

**A note on the harness, because it nearly inverted the result.** The
harness printed the per-mutant label from the suite's exit status, which
was correct, but it appended to the `survivors` list on the *wrong*
branch — so the summary line listed the killed mutants. Every
"survivor" that drove a design change was read off the correct
per-mutant label, so no decision was made on the bad list; but the
summary line was wrong, and it was wrong in the direction that makes a
result look better than it is. The list was fixed before the final run
and the table above is from the corrected run.

| Mutant | Killed by |
|---|---|
| M1 the witness is consumed only on success | `test_a_revoked_witness_cannot_be_retried_against_the_new_state` |
| M2 the state digest comparison is dropped | `test_a_changed_grant_constraint_is_refused_by_the_state_digest` |
| M3 the closure digest comparison is dropped | `test_a_redeployment_of_the_service_is_refused` |
| M4 the action binding is dropped | `test_an_action_that_is_not_the_witnessed_action_is_refused` |
| M5 the replay guard is dropped | `test_a_second_commit_with_the_same_witness_is_refused` |
| M8 qualification ignores the closure | `test_schema_valid_parameters_are_not_capability` |
| M9 qualification ignores the ceiling | `test_an_effect_outside_the_ceiling_is_refused` |
| M10 qualification ignores the purpose | `test_a_purpose_that_is_not_the_grants_purpose_is_refused` |
| M11 the closure digest ignores children | `test_a_redeployment_of_a_nested_file_is_refused` |
| M12 the witness expiry is not checked | `test_an_expired_witness_is_refused` |
| M13 the projection never reports a revocation | `test_a_revocation_between_proposal_and_commit_is_refused_at_commit` |
| M14 the projection never reports the policy epoch | `test_a_policy_epoch_change_between_proposal_and_commit_is_refused` |
| M15 the revocation is not checked at commit | the same tooth |
| M16 the policy epoch is not checked at commit | `test_a_policy_epoch_change_...` |
| M17 the policy digest is not checked at commit | `test_a_policy_digest_change_...` |
| M20 the ceiling field is not compared | `test_a_narrowed_effect_ceiling_...` |
| M21 the purpose field is not compared | `test_a_changed_purpose_...` |
| M22 the constraints are dropped from the projection | `test_a_changed_grant_constraint_...` |
| M23 the validity window is not checked | `test_a_commit_before_the_grant_becomes_valid_is_refused` |
| M24 the validity window's start is not compared | `test_a_widened_validity_window_...` |
| M25 the validity window's end is not compared | `test_a_narrowed_validity_window_...` |
| M6 the action-level ceiling check at commit | **obsolete** — the branch was removed as dead code |
| M7 the action-level purpose check at commit | **obsolete** — the branch was removed as dead code |

M6 and M7 (the action-level ceiling and purpose checks at commit) were
**removed from the module** when the harness showed they were dead code;
their mutant entries are obsolete and are reported as such rather than as
survivors.
## What remains unproven

Named precisely, per the slice's instruction and q5's DO-NOT-ADMIT.

1. **No real provider.** The sink is a fake callable in every test. No
   network, no provider, no real deployment was exercised. The closure
   graph is supplied by the caller; a caller that supplies a stale graph
   gets a faithful report of the stale graph. The gate proves the
   *binding*, not the honesty of the graph.
2. **No exactly-once claim beyond the model.** What is proved is *at most
   once per witness* inside one process. Exactly-once across a crash, a
   restart, or a second host is **not** proved and **not** claimed: a
   sink that performed the effect and then raised leaves the world changed
   with the witness consumed, and the module reports the failure rather
   than re-offering the witness. The `WitnessLedger` is in-memory, so a
   process restart loses the consumed set.
3. **Not wired into the live dispatch path.** `WitnessGate` is an
   adapter with a documented seam — qualify where the pipeline validates a
   candidate, sink where it dispatches — but no production call site was
   changed. The slice's acceptance is about the gate's behaviour, and the
   slice's constraints forbid touching other windows' files; the runtime
   loop's dispatch path (`loop.py`) is shared surface.
4. **The closure graph is not derived from anything.** There is no
   scanner that produces a `ClosureGraph` from a real skill, package or
   service deployment. The graph is a fixture. The digest is the
   mechanism; the population that would fill it is not built.
5. **Effect classes are strings.** `file.read` and `net.get` are labels,
   not a lattice. The gate checks membership in the ceiling; it does not
   know that `net.post` is stronger than `net.get`.
6. **The revocation set is per-process.** A revocation issued by another
   process is not visible to this one.
7. **No expiry against a real clock.** Every time value is a
   caller-supplied integer, so a caller that passes the wrong `now`
   controls the verdict.

## Files changed

| File | Change |
|---|---|
| `components/northstar-agent-runtime/proposal_witness.py` | NEW — the module |
| `components/northstar-agent-runtime/tests/test_proposal_witness.py` | NEW — 52 teeth |
| `components/northstar-agent-runtime/pyproject.toml` | one name added to `py-modules` (the module ships) |
| `components/northstar-agent-runtime/runtime_registration.py` | one registration added — the registry is the runtime's list of "every module", and a module on disk that the registry does not name is a gap the closure gate reports |
| `components/northstar-agent-runtime/tests/test_installed_surface_registration.py` | the flat and installed counts re-measured: 1614 → 1615 and 1637 → 1638 |
| `components/northstar-agent-runtime/tests/test_py_modules_list.py` | the wheel's entry count re-measured: 1637 → 1638 |
| `components/northstar-agent-runtime/tests/test_runtime_data_files.py` | the wheel's top-level module count re-measured: 1614 → 1615 |
| `tests/docbuild.py` | one name added to the API manifest |
| `docs/api/northstar-agent-runtime.md` | regenerated (`python3 tests/docbuild.py build`) |
| `tests/test_component_packaging_closure.py` | the runtime surface count ratchet moved 1637 → 1638, 1614 → 1615 |

The count ratchets are measurements, not preferences: the module ships,
so the installed surface grew by one, and the ratchets that pin the
surface must say so. The same is true of the registration: a module on
disk that the registry does not name is exactly the gap the
`registration_closure` gate exists to report, so shipping this module
without registering it would have been shipping a new gate failure.
