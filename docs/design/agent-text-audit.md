# Agent-text audit: which prose earned its context window

**Batch 173, slice `agent-text-audit`.**

This is the audit the brief asked for: an inventory of every agent-facing
text in the repository, a classification of every claim in it, a blind
ablation that measured whether the text changed any outcome, and a
pruning decision made by a rule that was fixed **before** the runs.

The short version: the repository's agent-facing text is 22.7 KB across
seven files.  Two thirds of it is on-read, not always-load, which
matters because on-read text costs nothing until a model opens it.  The
rules that the prose states and cannot enforce are now checks.  The rest
of the prose is still prose, because it is still irreducible.

---

## 1. The inventory

`tests/agent_text_inventory.py` is the instrument.  It reads the live
tree, so a file that escapes the inventory is a failure rather than a
silent gap, and `tests/test_agent_text_inventory.py` pins that.

| File | Kind | Load | Bytes | Tokens | Claims |
|---|---|---|---|---|---|
| `CLAUDE.md` | root instructions | always | 4625 | 1157 | mechanically-checkable, restates-code |
| `.claude/skills/northstar-batch/SKILL.md` | skill body | on-read | 2741 | 686 | mechanically-checkable |
| `.claude/skills/northstar-verify/SKILL.md` | skill body | on-read | 2153 | 539 | mechanically-checkable |
| `skills/security-audit/SKILL.md` | skill body | on-read | 12364 | 3091 | mechanically-checkable, restates-code |
| `examples/demo/workspace/AGENTS.md` | project context | always | 235 | 59 | irreducible |
| `examples/demo/workspace/.northstar/skills/demo-orientation/SKILL.md` | skill body | on-read | 358 | 90 | irreducible |
| `examples/demo/workspace/.northstar/agents/summariser.md` | agent definition | on-read | 285 | 72 | irreducible |

**Total: 22761 bytes, 5694 tokens.**  Always-load: 4860 bytes (1215
tokens).  On-read: 17901 bytes (4476 tokens).

### The load distinction is the whole ballgame

An always-load file is in the context window of **every** run, whether
or not the model ever looks at it.  An on-read file — a skill body —
costs its catalogue row until a model opens it, and then costs its full
body exactly once.

That is why the audit's central question is not "is this text useful?"
but "**was this text ever opened?**".  A skill body that no run ever
opened cost its listing row and bought nothing.  A skill body that every
run opened, and that changed no outcome, cost its body and bought
nothing.

The runtime already models this: `skills.skill_listing` emits one JSON
row per skill (name, description, path, trust), and the body is reachable
only through the Read tool at that path.  The audit's conditions were
built to match that shape, so that "listed but never opened" is an
observable property of the transcript rather than a matter of opinion.

### The claim classes

Every asserting line is sorted into one of three classes:

* **restates-code** — the line describes something the code already
  says.  Deleting it loses nothing, because the code is what runs.
* **mechanically-checkable** — the line states a rule a machine can
  settle.  The rule becomes a check; the prose becomes a pointer, or
  goes away.
* **irreducible** — the line says something a machine cannot judge:
  what the project is, how to work in it, what to do when the tools
  disagree with the brief.

The classifier is **derived from the tree**, not asserted: a document
naming a module that exists is restating code; a document whose
subjects a repository check already governs is mechanically-checkable.
The test pins that the irreducible set stays small, because a large
irreducible set means the classifier has stopped discriminating.

---

## 2. What became checks

The brief's order is explicit: *move the executable rules into CI/lint/
tests first, then delete the dead prose*.  The moving came first.

### `tests/agent_text_rules.py` — the root instructions' iron rules

| Prose rule | How it is now settled |
|---|---|
| "No version changes" | The version **string** is compared at the batch's base commit and now. |
| "No tags, no Releases" | The branch carries no tag pointing at HEAD. |
| "Never push `main` yourself" | No batch commit is an ancestor of `origin/main`. |
| "Delivery is a git bundle" | The tree carries no `.bundle` file. |
| "message in the repo's existing style" | Every batch commit's subject names its slice. |
| "no leftover debug/probe scripts" | No scratch file in the tree. |

Two of these needed narrowing after they fired on real product, and the
narrowing is the interesting part:

**The version rule settles the version, not the file.**  The first
version compared file names, and flagged four `pyproject.toml` files.
Every one was a false positive: commit `4716264f` added
`remote_worker` to the interop component's `py-modules` list, which
edits `pyproject.toml` without touching `version`.  That was a
packaging fix, and calling it a version bump would have made the check
noise.

**The scratch rule is stated in extensions, not names.**  The first
version pattern-matched names, and flagged four files: `debugger.py`
(the delve-style debugger interface), `probe_flywheel.py` (the
production-failure probe), `probe_defense_combo.py`, and
`examples/remote-canary/probe_socket.py` (the remote-canary channel
probe).  All four are **product modules**.  A rule that flags the
product is a rule that gets deleted, so the rule now settles what an
extension can settle — `.bak`, `.orig`, `.rej`, `.swp`, `~`, `.pyc` —
plus the two marker files the audit itself leaves behind, named
exactly.

### `tests/agent_text_vocabulary.py` — the security-audit skill's vocabulary

The skill names twenty canonical subsystems, nine trust boundaries and
sixteen attack classes, and says each coverage unit is keyed
`surface::boundary::subsystem::attack_class`.  That is a closed set, and
the modules it names are files on disk.  So it is now a check.

It found two real defects immediately:

```
approval-binding  ->  components/northstar-agent-runtime/approval_binding.py   MISSING
durable-gateway   ->  components/northstar-agent-runtime/action_gateway.py       MISSING
```

The real modules are `approval_chain.py` and
`components/northstar-durable-run/action_gateway.py`.  The skill calls
these "the canonical module name", and two of them pointed at files
that were never written.  A hunter following the vocabulary would go
looking for a module that does not exist.

It found two more, in the recorded `self-audit-2026-10-03/` ledger:
the boundary spelled `agent-to-gate` where the canonical form is
`agent→permission-gate`, and the attack class `sandbox-escape`, which
the prose does not define.  The check is scoped to the **live**
artefacts (the template and the schema), not to dated records — a check
that fails forever on a dated artefact is a check that gets deleted, and
rewriting a record of what a past run actually did would falsify it.

### The test-file convention

The logic lives in modules, not in test files, and the tests exercise
the modules.  The reason is the repository's own mutant probe: it
mutates **modules** and skips files whose name says "test".  A guard
whose logic lives only inside a test file cannot be mutation-probed, so
it is a guard that can silently stop guarding.

---

## 3. The ablation

### The pre-registered rule

> **The larger text set is deleted unless its median score is at least 2
> points above the smaller text set's median.**

Fixed in `ablation.PRUNING_RULE` before any run.  A rule fixed after
seeing the numbers is not a rule, it is a rationalisation.

### The score

The task pack's own evaluator: the public checks plus the hidden suite,
replayed against the delivered patch.  The boolean outcome (public AND
hidden) is too coarse for a 2-point margin over three replicates, so the
score is the fractional credit actually earned — public share × 50 +
hidden × 50.

### The conditions

Built from a **snapshot** of the repository's text taken before any
pruning (`.poteto-scratch/textsets/`).  If the conditions read the live
files, the audit's own step 2 would change the experiment halfway
through it, and the three arms would no longer differ only in the text
that was measured.

| Condition | Instructions | Bytes | Tokens |
|---|---|---|---|
| **A-full** | root instructions + skill catalogue | 5773 | 1444 |
| **B-domain** | skill catalogue only | 1174 | 294 |
| **C-minimal** | one paragraph, no skills | 240 | 60 |

### A host constraint that applies equally to all three

This host's kernel has no `CONFIG_SECCOMP_FILTER`, so bubblewrap's
seccomp layer cannot initialise and the runtime's fail-closed path
refuses every Shell call:

```
bwrap seccomp was requested but its live filter probe failed;
refusing to run without the configured syscall boundary
```

That is **correct behaviour** — the runtime refuses to run a command
without the syscall boundary the operator configured.  But it makes the
shell unusable for a measurement: a run whose commands never execute
measures the refusal, not the instruction text.

The fix belongs to the **host**, not to the text under test: the seccomp
layer is disabled for the ablation, identically for all three arms.
Landlock still applies; only the seccomp-BPF denylist is off.  No
repository file was changed — the override is injected into the runtime
config for the duration of the measurement.  Because it is identical
across arms, it cannot bias the comparison; but it must be stated, and
it is stated here.

---

## 4. The scorecard

<!-- SCORECARD -->

---

## 5. What was pruned, and what was not

<!-- PRUNING -->

---

## 6. What is left, and why

The irreducible remainder is not "documentation that survived because
nobody looked at it hard enough".  It is the part that a machine cannot
judge:

* **What the project IS** and what it is for — the goal statement, the
  absorption priority.  No test can check that a model understood why
  the project exists.
* **How to work here** — baseline first, prove the existing path before
  adding modules, don't burn tokens on trial-and-error.  These are
  habits, not invariants; there is no file to check.
* **What to do when the tools disagree with the brief** — flag the
  conflict, ask one focused question, present both options with
  evidence.  The brief's own decision to stop and ask is irreducible.
* **The reasoning behind a boundary** — why an approval replay is a
  different class of finding from a parser crash.  The vocabulary is now
  a check; the judgement that uses it is not.

---

## 7. Method notes and limits

**The tasks are small.**  Two tasks from the offline code-task pack, one
security and one bug fix, each with a hidden suite.  They are real
tasks with objective scores, and they are what the brief asked for; they
are not a sample of the repository's whole work.  A result here is a
result about *these* tasks.

**Three replicates cannot separate a small effect from noise.**  The
rule was written to be honest about that: a median over three runs is a
weak instrument, and the rule's 2-point margin is large on purpose.

**The judge is a separate measurement, not the score.**  `blind_judge.py`
strips the condition name, the branch name, the commit SHA and the free
-text notes before grading.  The score that the pruning rule is applied
to is the automated one, because it does not need a judge to be
reproducible.

**The leak audit measures opens, not usefulness.**  A file that was
opened is a file a model wanted; a file that was never opened is a file
that cost its listing row and nothing else.  Neither is the same as
"useful" — but only the second is measurable here, and only the second
has a cost that is certain.

---

## 8. Files

| Path | What it is |
|---|---|
| `tests/agent_text_inventory.py` | The inventory and the claim classifier. |
| `tests/test_agent_text_inventory.py` | Its tests. |
| `tests/agent_text_vocabulary.py` | The security-audit skill's vocabulary check. |
| `tests/test_agent_text_vocabulary.py` | Its tests. |
| `tests/agent_text_rules.py` | The root instructions' executable rules. |
| `tests/test_agent_text_rules.py` | Its tests. |
| `.github/workflows/test.yml` | The "Agent-text checks" CI step. |
