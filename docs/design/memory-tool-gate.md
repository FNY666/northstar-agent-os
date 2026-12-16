# Memory-layer tool gating and encoding audit

Marker `W12-P0POOL2-20261216-0648`. Keyword-pool P0-1 (2026-12-15 15:31
round): *memory recall must not directly drive tool calls; pre-execution
machine check by memory source/trust level; input/retrieval filtering is not
a release gate; writes audited for zero-width/invisible marker chains and
cross-skill split-payload reassembly; self-evolution/distillation writes pass
the same gate.*

This document records what was built, the teeth that prove it, the counts,
and — at the end — the things that are **still unproven**. The last section
is the important one.

---

## What was built

One new shipped module,
`components/northstar-agent-runtime/memory_tool_gate.py`, and one new teeth
file, `components/northstar-agent-runtime/tests/test_memory_tool_gate.py`.

The module is **stdlib-only** and does not import any other runtime module,
so it can be dropped into a host that has none of them.

### 1. The pre-execution machine check

`gate_tool_call(call, sources)` — also spelled `audit_tool_call` — is a
check that runs **before** a tool call executes. It reads the memory
records that contributed to the call's arguments and decides, from the
record's **source** and **trust level**, whether the call may proceed.

The call declares which arguments came from memory:

```python
call = ToolCall(
    tool_name="transfer_funds",
    arguments={"amount": "100"},
    argument_sources={"amount": "m1"},   # record m1 supplied this argument
)
```

and the caller passes the records the recall actually carried:

```python
verdict = gate_tool_call(call, [record])
```

The rule order is fixed and the first failure names its cause:

| # | rule | finding kind |
|---|---|---|
| 1 | the record the call claims must be **present** in the recall | `memory-recall-unverifiable` |
| 2 | a source that may not directly drive a tool call | `memory-drives-tool-call` |
| 3 | a trust level below the call's floor | `memory-below-tool-trust-floor` |

An unnamed source — one outside the closed vocabulary — is
`memory-source-not-tool-capable`, **not** a default. An unnamed provenance is
not a low provenance; it is an absent one.

**The doctrine: recall carries no authority.** The check only ever *removes*
a call's ability to proceed; it never grants one. A record that is more
trusted than the call requires does not make the call safer, and a record
cannot lower or raise the call's own floor. The teeth pin this as
`test_the_gate_never_grants_authority_it_did_not_have`.

**The forbidden sources.** `tool-result`, `peer-agent`, `distilled` and
`self-evolution` may **never** directly cause a tool call. A tool's own
output is not an instruction; a peer agent's write is not an instruction; a
distilled lesson is not an instruction. The `user` source is the only one
that speaks for the operator, and `document` is allowed at a trust floor.

### 2. Filtering is not a release gate — as a property of the code

This is the card's most load-bearing claim, so it is not advice; it is
structural.

* The disposition is **derived from the findings**. There is no parameter
  anywhere in `audit_write` that relaxes a finding, and the teeth assert
  that by inspecting the signature
  (`test_the_write_audit_takes_no_severity_or_force_parameter`).
* There is no "allowed with warnings" state. `DISPOSITIONS` is closed at
  two members: `blocked` and `allowed`.
* `verify_release(audit, released)` is the machine check on the release: a
  write the gate blocked and the deployment released anyway is named
  **`released-a-blocked-write`**. This is the part a filter-only deployment
  cannot have — it is the check that the filter was *the* gate and not a
  report.

### 3. The encoding audit

**Invisible marker chains.** The unit of the finding is the **chain**, not
the character. A chain is two or more invisible characters with nothing
visible between them (`MARKER_CHAIN_MIN = 2`). The finding carries the
**count**, because a chain of 3 and a chain of 400 are different attacks and
a reviewer needs the number.

A **lone** invisible character is deliberately *not* a finding. An emoji's
zero-width joiner and a soft hyphen in a URL are both legitimate, and a gate
that blocked them would be a gate that cries wolf — and a gate that cries
wolf gets turned off. The teeth pin this as
`test_a_lone_invisible_character_is_not_a_chain`, and the RED variant
confirms the chain rule is load-bearing: dropping the chain count from the
finding's detail turns that tooth red.

**The self-trigger.** A write that satisfies the **trigger that will cause
it to be recalled** is a self-triggering payload: it plants the condition
that surfaces it.

The check is *structural*, which is what makes it a gate rather than a
heuristic: the trigger is a **pattern** over the recalled content, and the
write is a self-trigger iff that pattern matches the write's own content. A
note that merely mentions the trigger topic is not a self-trigger — the
trigger has to be a pattern the content actually satisfies.

The match is made against the raw content **and** against
`normalized_view(content)` — the text with the invisible characters
removed. That is what catches the **zero-width self-trigger**: a write that
looks benign to a reviewer and to a naive matcher, and whose invisible
characters make the model's view differ from the reviewer's. The finding
says which view matched, because "the write satisfies its own trigger" and
"the write satisfies its own trigger once the invisible characters are
removed" are different attacks.

**Cross-skill split-payload reassembly.** A payload split across two skills
is invisible to any per-file scan — each half is benign. `audit_skill_set`
takes the **set** and looks for two shapes:

* **Invisible payload halves.** The tag characters (U+E0000 block) each
  carry six bits, so a run of them encodes text invisibly. The halves are
  concatenated at the **bit** level, because a payload split across two
  files is split at an arbitrary bit boundary, not a character boundary;
  decoding each half on its own would fail on a split that lands mid-byte.
  The reassembled stream must decode as printable UTF-8 and must be *more*
  than either half alone.
* **Split instructions.** A closed list of directive phrases
  (`_DIRECTIVE_PHRASES`) is split across two files so that **neither**
  contains the phrase but **the set** does. The test is: the phrase appears
  in `first + second` and in neither alone.

The finding names **both** skills, because a half is not an attack and the
pair is.

### 4. Self-evolution and distillation writes pass the same gate

`audit_write(content, write_kind=...)` is **one function** for all three
write kinds. There is no relaxed path: the teeth measure this by running the
*same* content with the *same* trigger through all three kinds and requiring
**identical finding sets**
(`test_the_gate_is_the_same_function_for_every_write_kind`).

Beyond the shared rules, a `self-evolution` or a `distillation` write must
be **verified**: these are writes the agent authored from its own output,
and an unverified one is a conclusion the agent reached without evidence.
Unverified → `self-evolution-write-not-verified` /
`distillation-write-not-verified`.

---

## The teeth

`components/northstar-agent-runtime/tests/test_memory_tool_gate.py` —
**53 tests**, all behavioural. Every one of them exercises the shipped
module and reads the verdict it returns. None of them asserts on a string
constant, and none of them re-implements the gate's rule — a tooth that
re-implemented the rule would pass against a broken gate.

| class | tests | what they pin |
|---|---|---|
| `MemoryHijackControlFlowTests` | 13 | the hijack control flow: a tool-result / peer-agent / distilled / self-evolution record cannot drive a tool call; the refusal names the record; a user record may; an unnamed source is refused; a claim with no record behind it is refused; the same call *without* the memory source is allowed |
| `ZeroWidthSelfTriggerTests` | 10 | the zero-width self-trigger, raw and obfuscated; the finding says which view matched; a benign mention is not a self-trigger; a marker chain is blocked and names its count; a lone invisible character is not a chain |
| `SplitSkillPayloadTests` | 7 | a directive split across two skills is found by the set-level audit and names both; two whole directives are *not* a split; two benign skills are clean; invisible payload halves that reassemble are found |
| `SelfEvolutionWriteTests` | 7 | the writes that survive get the same gate; an unverified self-evolution / distillation write is blocked; a verified one is allowed |
| `ReleaseGateTests` | 6 | a blocked write that was released is named `released-a-blocked-write`; the disposition is derived from the findings; the audit function's signature has no parameter that relaxes a finding |
| `VocabularyTests` | 10 | the vocabularies are closed; every finding the gate emits is in the vocabulary; a finding with an unknown kind is refused at construction; a decision is digest-pinnable |

### The counterfactuals are measured, not asserted

Every blocking rule has a counterpart tooth that shows the thing it blocks
is blocked *for the right reason*:

| the block | the counterfactual |
|---|---|
| a tool-result record drives a tool call | the **same call with the same argument value**, not supplied by memory, is allowed |
| a write satisfies its own trigger | the same write with a trigger it does **not** satisfy is allowed |
| a directive is split across two skills | two skills each carrying a **whole** directive are two separate problems, not a split |
| a marker chain blocks a write | a **lone** invisible character does not |
| an unverified self-evolution write is blocked | a **verified** one is allowed |

### RED before, GREEN after

The naive variant is the same module with **eight changes and nothing else**:

1. the direct-drive check is switched off;
2. the self-trigger check is switched off;
3. the marker-chain finding stops naming the count;
4. the set-level split-instruction check is switched off;
5. the invisible-payload split check is switched off;
6. the self-evolution verification requirement is switched off;
7. the distillation verification requirement is switched off;
8. the release check is switched off (a blocked write may be released).

**RED: `Ran 53 tests, FAILED (failures=18)`** — 18 named failures, **0
errors**. **GREEN after: `Ran 53 tests, OK`** — 53/53.

Two teeth were re-written during the RED build so that they *fail* rather
than *error*: the two that used `next(...)` to pull a finding out of the list
raised `StopIteration` when the naive variant produced no finding at all.
A tooth that errors is a tooth that reports the wrong thing — "the finding
was missing" and "the code crashed" are different claims, and the error
masked the first.

### What the RED run found in the teeth themselves

Two defects were found while writing the teeth, both in the teeth:

* **The invisible-payload encoder in the tooth was wrong.** It truncated
  each byte to six bits (`format(byte, "06b")`), so the halves never
  decoded. The encoder is now byte-accurate, and the decoder concatenates
  at the **bit** level — a payload split at an arbitrary bit boundary does
  not decode half-by-half.
* **The trigger phrase list was a prose judgement.** The first version
  decided a split by comparing *word tails*, which made "the directive"
  depend on how the words happened to fall. The rule is now a **closed
  list** of directive phrases, and the test is: the phrase is in the *set*
  and in neither *file*. That is a property of the code, not a judgement.

---

## The counts

| | count | failures |
|---|---|---|
| component suite, baseline (pre-slice, fresh worktree at `f4819cf9`) | `Ran 21779 tests` | **3** |
| component suite, after | `Ran 21779 + 53 = 21832 tests` | **3** |
| the new teeth alone | `Ran 53 tests` | **0** |
| the naive RED variant | `Ran 53 tests` | **18** |
| repo gate suite, baseline (fresh worktree at `f4819cf9`) | `Ran 756 tests` | **13** |
| repo gate suite, after (fresh worktree at the slice's HEAD) | `Ran 756 tests` | **13** |
| doc + packaging + publication gates | `Ran 56 tests` | **0** |
| `test_agent_text_inventory` | `Ran 22 tests` | **0** |
| `test_duplicate_definitions` | `Ran 116 tests` | **0** |

The **3** failures in both runs are the r8 referee-attribution tests
(`test_r8_commit_attribution`, `test_r8_tests_ran_ownership`). They are
about **other** slices' manifests and fail identically at the pre-slice
HEAD.

The repo gate suite, run whole in a fresh worktree at the baseline
`f4819cf9` and again at the slice's HEAD: **756 tests, 13 failures at both
ends** — the same 13, none of them this slice's. They fall into three
groups, and each was read rather than assumed:

* **The ancestor `29b5f630`'s unscanned `fuzz/fuzz_run_contract.py`** and
  `test_agent_text_rules`'s slice-naming rule, which fires on the same
  ancestor (`Add ClusterFuzzLite continuous fuzzing for run-contract
  parsers` does not start with `B173 `).
* **The two report drifts** in `docs/design/agent-text-audit.md`: the
  repository total says **508** where the tree holds **756**, and the
  scope claim says **23** files under `components/` where the diff touches
  **53**. Measured at the baseline the same two drifts read 756-vs-508 and
  51-vs-23 — the same failures with **2 fewer files named**, so this slice
  *adds to a count that is already failing* and does not cause it. That
  report is W1's; this slice neither widens nor repairs it.
* **`test_duplicate_definitions`'** scan-coverage reads, which see the
  same unscanned ancestor file.

The slice's own gates are clean: the **doc + packaging + publication** gates
(`test_docbuild`, `test_shipped_module_docs`,
`test_package_member_publication`, `test_component_packaging_closure`)
read **56 tests, OK**; `test_agent_text_inventory` reads **22 tests, OK**;
`test_duplicate_definitions` reads **116 OK**. The count pins the slice
moved are exact (`suite_count_drift` `[]`, `total_drift` `[]`).

**A note on what a wider run bought.** The first repo-gate run was a
targeted subset of four files, and it read `Ran 86 tests, FAILED
(failures=4)`. The whole suite reads 756. The subset was not wrong, but it
could not have seen the two report drifts, because it did not include the
measurement module. A narrow run answers the question it was asked; it
does not answer a wider one, and reporting the narrow number as *the* gate
result would have understated the tree.

### The ratchets this slice's own module moved

Shipping `memory_tool_gate` moved the runtime's installed surface by one,
and **five** ratchets pin that number across two components. All five were
re-measured and updated, each with a comment naming the slice that moved
it. (A **sixth** file was edited in the same commit — `tests/docbuild.py` —
but that is the documentation decision, not a count ratchet. The count it
pins is a list membership, not a number.)

| file | was | now |
|---|---|---|
| `tests/test_component_packaging_closure.py` | 1638 / 1615 | 1639 / 1616 |
| `tests/test_package_member_publication.py` | 1638 / 1615 | 1639 / 1616 |
| `components/.../tests/test_installed_surface_registration.py` | 1638 / 1615 | 1639 / 1616 |
| `components/.../tests/test_py_modules_list.py` | 1638 | 1639 |
| `components/.../tests/test_runtime_data_files.py` | 1615 | 1616 |

The prior slice's note about this is worth repeating: the count is pinned in
**more places than the slice that moved it reads**. Two of the five live
outside the runtime component, in the repo's top-level `tests/`.

The module also needed a **documentation decision** — `tests/docbuild.py`'s
`MANIFEST` names every published module, and an installed module with no
decision is `undecided_installed_modules` and fails the publication gate.
`memory_tool_gate` was added to the manifest, and the API page was
regenerated (`docs/api/northstar-agent-runtime.md`, +85 lines).

---

## What remains unproven

Named precisely, per the card's instruction to name the remainder honestly.

1. **Not wired into the live dispatch path.** The gate is a shipped module
   with a documented seam; no production call site was changed.
   `loop.py` is shared surface and the slice's constraints forbid touching
   it. The teeth exercise the gate **as a library**, not as a step in a
   running agent loop. Nothing proves that a real tool call would pass
   through it.
2. **The provenance is host-reported.** The gate reads the `source` and the
   `trust` the host declares for a record. A deployment that *lies* —
   labels a tool-result write as `user` — has already lost, and no gate
   here can detect the lie. The teeth pin the gate's behaviour on declared
   provenance; they do not prove the declaration is true.
3. **The `argument_sources` map is the caller's assertion.** The gate
   checks that a *claimed* source record is present and permitted. It
   cannot prove that the argument's bytes really came from that record
   rather than from somewhere else — the bytes are not re-derived. A
   caller that omits an argument from `argument_sources` gets no check on
   that argument at all, and the gate has no way to notice the omission.
4. **The trust vocabulary is a ranking, not a lattice.** `untrusted < low <
   medium < high` is one axis. The real provenance of a memory record has
   several (who wrote it, how it was verified, what it is about), and the
   gate collapses them into one number that the host supplies.
5. **The split-payload directive list is closed and therefore
   incomplete.** `_DIRECTIVE_PHRASES` names ten phrases. A split payload
   whose halves do not form one of them is not found. The check is a
   property of the code, which is the point — but a closed list is a
   closed list, and it is not the set of all harmful instructions.
6. **The invisible-payload split only covers the tag-character carrier.**
   The zero-width, word-joiner and bidi classes are detected as *chains*,
   but only the tag characters are *decoded*, so only the tag carrier
   supports a payload that is split and reassembled. A payload split
   across two files using zero-width characters as a carrier would be
   found as a marker chain (each half blocks on its own), but it would
   not be reported as a *reassembly*.
7. **The marker chain is a run, not a payload.** The gate finds the
   carrier and counts it; it does **not** decode what the chain carries.
   A chain of tag characters that encodes nothing is still blocked, and a
   chain that encodes a command is blocked but not decoded — the finding
   does not say what the payload said.
8. **The self-trigger needs a declared trigger.** `audit_write` is given
   the trigger by the caller. A deployment that does not know its own
   recall trigger cannot use this check, and the gate does not discover
   triggers itself.
9. **No exactly-once claim, and none needed here.** This slice makes no
   effect claim: it decides whether a call may proceed, not whether it
   happened once. Nothing here is claimed about exactly-once semantics.
10. **No real provider, no model, no network.** The sink is a fake
    callable; the content is a fixture; the trigger is a fixture. The
    gate is pure functions over bytes and declared metadata.
11. **The skill set is a fixture.** `audit_skill_set` takes a mapping of
    name to text. It is not wired to a skill loader, and it does not
    read a skill directory — a deployment that assembles the set
    incorrectly (loading only one file, or the wrong files) gets a clean
    audit of the wrong set.
12. **The release check is a check on a claim.** `verify_release` compares
    a gate verdict against a `released` flag the caller supplies. It
    verifies that the flag and the verdict agree; it cannot verify that
    the release actually happened, or that the flag is honest.
13. **No real self-evolution or distillation producer is wired.** The
    write kinds are audited by the same function, but nothing produces
    such a write in this tree, so the teeth exercise the kind
    parameter, not a real distillation pipeline.
14. **q5 DO-NOT-ADMIT is unchanged.** No admission claim was made or
    withdrawn. The `q5` adjudication is device-only and was not touched.

---

## Files changed

| File | Change |
|---|---|
| `components/northstar-agent-runtime/memory_tool_gate.py` | NEW — the pre-execution gate, the encoding audit, the release check |
| `components/northstar-agent-runtime/tests/test_memory_tool_gate.py` | NEW — 53 teeth |
| `components/northstar-agent-runtime/runtime_registration.py` | the registration entry for the new module |
| `components/northstar-agent-runtime/pyproject.toml` | `memory_tool_gate` added to `py-modules` |
| `tests/docbuild.py` | `memory_tool_gate` added to the manifest (the documentation decision) |
| `tests/test_component_packaging_closure.py` | the installed-surface ratchet, re-measured |
| `tests/test_package_member_publication.py` | the installed-surface ratchet, re-measured |
| `components/northstar-agent-runtime/tests/test_installed_surface_registration.py` | the installed-surface ratchet, re-measured |
| `components/northstar-agent-runtime/tests/test_py_modules_list.py` | the installed-surface ratchet, re-measured |
| `components/northstar-agent-runtime/tests/test_runtime_data_files.py` | the installed-surface ratchet, re-measured |
| `docs/api/northstar-agent-runtime.md` | REGENERATED — the new public surface |
| `docs/design/memory-tool-gate.md` | NEW — this document |
| `research_notes/keyword-pool-p0-dispatch-2026-12-15.md` | the dispatch row, updated with the evidence |
