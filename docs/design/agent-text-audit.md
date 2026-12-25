# Agent-text audit: which prose earned its context window

**Batch 173, slice `agent-text-audit`.**

This is the audit the brief asked for: an inventory of every agent-facing
text in the repository, a classification of every **assertion** in it, a
blind ablation that measures whether the text changed any outcome, and a
pruning decision made by a rule that was fixed **before** the runs.

The short version: the repository's agent-facing text is 22.8 KB (22,761
bytes) across seven files.  Four fifths of it is on-read, not
always-load, which
matters because on-read text costs nothing until a model opens it.  The
rules that the prose states and cannot enforce are now checks.

Two results are worth stating up front, because both are the opposite of
what the audit set out expecting:

1. **Converting prose into checks saved 739 bytes out of 21883 — 3.4%.**
   A pointer to a check costs about what the prose it replaces cost.  The
   value of the conversion is not the tokens; it is that the rules stop
   being *stated* and start being *true*.
2. **Only about 8% of the agent text is mechanically checkable at all.**
   Classified per line rather than per file, `CLAUDE.md` has 435
   checkable bytes out of 4487 (9.7%), and the security-audit skill has
   967 out of 11896 (8.1%) — and that 967 is 891 checkable plus 76 that
   restate code.  The rest is irreducible: the method, the judgement, the
   goal.  The file-level view said the opposite, and the file-level view
   was wrong.

And one the ablation produced, which the brief should have anticipated
and this audit's own tooling made hard to see:

3. **The score saturated, so the pruning verdict is uninformative.**
   Eighteen runs — two tasks × three conditions × three replicates — and
   every one of them earned every public check and every hidden check.
   The metric's spread across the whole experiment is **zero**, so the
   pre-registered rule's verdict of "prune" (margin 0.0 against a
   threshold of 2) is a statement about the instrument as much as about
   the text.  The rule is applied and recorded; what it licenses is
   scoped to what the measurement actually supports (section 5).

   The measurement that *does* discriminate is the leak audit.  Its
   first reading was unambiguous — **three skill bodies, eighteen runs,
   zero opens** — and it was **withdrawn**, because it was measuring a
   broken instrument: the eighteen runs never had the skills in front of
   the model at all.  The harness installed them into the fixture
   *after* the fixture's Git commit, and the runtime runs the agent in a
   detached worktree built from that commit — so an untracked skill was
   never in the agent's workspace.  "Never opened" was true because the
   skill was never there to open.

   **The arms were re-run with that fixed, and the leak audit now reads
   the opposite way: four of eighteen runs opened a skill, every one of
   them on the security task.**  The catalogue is not dead weight; it is
   load-bearing on exactly the task it was written for.  Section 4.1
   has the mechanism and the evidence; section 4 has the re-measured
   counts; section 5 re-scopes what the verdict licenses.

4. **There is a second measurement with spread, and it does not settle
   the question either.**  The per-test counts the harness records
   alongside the score — the model's *own* tests, the ones the fixture
   did not define — do vary: **0 to 15** across the eighteen runs, with
   medians of 7.5 (`A-full`), 7.0 (`B-domain`) and 4.0 (`C-minimal`).
   The arms given more text wrote more of their own tests, which points
   the same way as the leak audit.  But it is **not significant**
   (`A-full` vs `C-minimal`, p = 0.38), and in all eighteen runs the
   model's own tests *all passed* — so the metric counts self-testing
   volume, a **behaviour**, not solution quality.  It is the route out
   of saturation, not a result from it.  Section 4.2 reads it in full.

---

## 1. The inventory

`tests/agent_text_inventory.py` is the instrument.  It reads the live
tree, so a file that escapes the inventory is a failure rather than a
silent gap, and `tests/test_agent_text_inventory.py` pins that.

The table is the tree **as it stood before the pruning** — the
pruning's own effect is measured in section 5.

| File | Kind | Load | Bytes | Tokens | Claims |
|---|---|---|---|---|---|
| `CLAUDE.md` | root instructions | always | 4625 | 1157 | mechanically-checkable, restates-code |
| `.claude/skills/northstar-batch/SKILL.md` | skill body | on-read | 2741 | 686 | mechanically-checkable |
| `.claude/skills/northstar-verify/SKILL.md` | skill body | on-read | 2153 | 539 | mechanically-checkable |
| `skills/security-audit/SKILL.md` | skill body | on-read | 12364 | 3091 | mechanically-checkable, restates-code |
| `examples/demo/workspace/AGENTS.md` | project context | always | 235 | 59 | irreducible |
| `examples/demo/workspace/.northstar/skills/demo-orientation/SKILL.md` | skill body | on-read | 358 | 90 | irreducible |
| `examples/demo/workspace/.northstar/agents/summariser.md` | agent definition | on-read | 285 | 72 | irreducible |

**Total: 22761 bytes, 5694 tokens.**  Always-load: 4860 bytes (1216
tokens).  On-read: 17901 bytes (4478 tokens).

> **A note on the token column.**  Each row's token count is that file's
> own bytes divided by four and rounded up — the instrument's own
> formula (`agent_text_inventory.BYTES_PER_TOKEN`), applied per file.  The
> two group totals are therefore the **sum of the rows above them**
> (1216 + 4478 = 5694), not the group byte sum divided by four: dividing
> 4860 by four and rounding up gives 1215, and 17901 gives 4476, which
> is two tokens short of the rows.  A total that does not equal the sum
> of the rows is the same defect the pruning table had, and it is the
> kind of arithmetic error a reader cannot see and a check can.

> **A note on the numbers.**  The first version of the inventory counted
> `.poteto-scratch/` — the audit's own scratch tree, which holds COPIES of
> the agent text (the pre-prune snapshots and the ablation's per-run
> skill installs).  That inflated the total to 28 KB and put three files
> in the table that are not part of the product.  The inventory now skips
> the scratch tree, `build/`, `__pycache__` and the like, and the
> coverage test uses the same rule — a test and the thing it tests must
> agree about what counts.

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

### The classification is per LINE, not per file

A file-level class sorts the tree; it does not say what to delete.  So
every asserting line is classified on its own, with the same derivation
applied to that line alone, and the bytes are totalled per class:

| File | Bytes | restates-code | mechanically-checkable | irreducible |
|---|---|---|---|---|
| `CLAUDE.md` | 4487 | 0 | 435 | 3692 |
| `skills/security-audit/SKILL.md` | 11896 | 76 | 891 | 10196 |
| `.claude/skills/northstar-batch/SKILL.md` | 2671 | 0 | 204 | 2247 |
| `.claude/skills/northstar-verify/SKILL.md` | 2090 | 0 | 70 | 1888 |
| `examples/demo/workspace/AGENTS.md` | 235 | 0 | 0 | 202 |
| `examples/demo/workspace/.northstar/skills/demo-orientation/SKILL.md` | 358 | 0 | 0 | 350 |
| `examples/demo/workspace/.northstar/agents/summariser.md` | 285 | 0 | 0 | 276 |

The three class columns do not sum to the file's size, and they are not
meant to.  They count **asserting lines only** — a line that makes a
claim a machine could check or that the code already states.  Headings,
blank lines, table scaffolding, code fences and the connecting prose
carry no claim, so they are in none of the three columns.  The
remainder is structural text, not unclassified assertion.

The columns are the tree as it stands **after** the pruning, so this
table and the inventory table above it measure the same tree at two
different moments, and the difference between them is the pruning's
effect.  `tests/agent_text_measurements.py` checks that the byte column
here still matches the files on disk.

This is the sharper finding, and it is the opposite of what the
file-level view suggested.  The security-audit skill *looked* like the
most checkable file in the tree — it had a module in it — but only
**967 of its 11896 bytes** are restated code or checkable prose.  The
other 10196 bytes are irreducible: the six-phase method, the attack
class definitions, the operating modes.  A file-level class would have
said "this file is mostly checkable, prune it"; the line-level class
says "prune these 800 bytes and keep 10 KB of method".

The root instructions tell the same story: 435 of 4487 bytes are
checkable.  Everything else is judgement.

Across the whole tree, 1676 of 22022 bytes (7.6%) are restated code or
checkable prose.  The other 92% is irreducible or structural — the
asserting irreducible bytes alone are 18851 of 22022 (85.6%), and the
remaining 1495 bytes are headings, blank lines and table scaffolding
that carry no claim at all.  Which is the whole answer to "how much of
this can a machine settle?": not much, and the audit had better say so
than pretend otherwise.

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

The skill names nineteen canonical subsystems, nine trust boundaries and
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

### Do the checks actually fire?

A check that cannot fail is worse than no check: it is a false assurance.
Both were proven to fail on a clean worktree, not merely to pass:

* **The vocabulary check.**  Changing one boundary in the skill's prose
  from `agent→permission-gate` to `agent→permission-gate-X` produced
  `boundary in the prose but not the canonical list` — and the reverse
  error, so the check is bidirectional.  A second boundary was broken the
  same way, and the check named the right one.
* **The rules check.**  A commit whose subject does not name the slice
  produced `subject does not name the slice: 'a commit that does not name
  its slice'`.

The worktree was then restored and both went green again, so the red was
the defect and not the environment.

### The audit's own numbers, as a check

The audit kept hitting one failure mode: **a document that quotes a
number drifts from the code that produced it.**  The pruning table's
after-sizes were hand-typed; the total under them was hand-typed; the
test count in the results table was hand-typed.  Each is a copy of
something the tree can compute, and each can rot.

So the copy is checked.  `tests/agent_text_measurements.py` reads the
report's pruning table and compares every `after` size against the file
on disk, and compares the stated total against the sum of the rows above
it.  It is in CI next to the other two checks.

It earned its keep immediately: it found that the report's "after" total
said **21287** while the rows summed to **21144** — the total was wrong
by 143 bytes, because the `northstar-verify` row had been written before
that file's final size was settled.  The corrected saving is **739
bytes (3.4%)**, not the 596 (2.7%) the report claimed.  The prose was
not wrong in its argument; it was wrong in its arithmetic, and only a
check could have said so.

This is the brief's step 4 pointed at the audit itself: a recurring
failure mode became a test, not another paragraph of prose.

### 2.1 Two duplicate guards, and the blind spot between them

The repository carries two guards against the same defect: a module that
defines the same top-level name twice.  The defect is not cosmetic.
Python's namespace holds one entry per name, so the second definition
replaces the first — the first is dead code that can never be called,
and which copy wins depends on where in the file it sits.  The
repository's own `ba_*` family shipped fifty files with a byte-identical
duplicate block, and each of them ran its self-test twice.

The two guards covered DIFFERENT surfaces, and neither covered the whole:

| Guard | Surface it read | Missed |
|---|---|---|
| `tests/test_duplicate_definitions.py` | five directories: `components/`, `tests/`, `tools/`, `scripts/`, `examples/` | `research/` (261 files), `benchmarks/` (37), `docs/` (1) — **299 of 3,626 tracked Python files** |
| `harness_duplicate_definitions` (in `tests/agent_text_measurements.py`) | ONE directory: `research/agent-text-ablation-2026-12/` | everything else — **including the guard module that contains it** |

Both gaps were invisible for the same reason: **the checks PASSED.**  The
rule holds on the part each scan looked at, so the uncovered part was
never in question.  The second gap was worse than merely partial: the
guard that could not see a duplicate in the guard module was the guard
whose own file carried one.  `_count_test_methods` was defined twice in
`tests/agent_text_measurements.py`, at lines 1335 and 1354, with
byte-identical bodies.  The repository-wide scan caught it — by luck of
placement, since the guard module happens to live in `tests/`, which
that scan walks.  Nothing about the design made that true.

Both gaps are now closed, and the closure is measured rather than
asserted:

* The repository-wide scan now walks every tracked Python file.  Its
  coverage is asserted against `git ls-files` in a test, so a directory
  added later cannot fall out of it silently — which is exactly how
  `research/` and `benchmarks/` fell out of it in the first place.
* The CLI's duplicate check now reads the **instrument**: the ablation
  harness and the audit's own `tests/` directory, which is where the
  guard module lives.  It can therefore see itself.

The re-measurement over the widened surface is a result worth stating:
**3,626 tracked Python files, all of them parse, and ZERO of them
define a top-level name twice.**  The previous "zero duplicates" was a
statement about 3,327 files wearing the label of a statement about
3,626.  The widened scan finds no new defect — so this slice closed a
blind spot rather than fixing a bug, and says so.

Three files rebind a top-level *assignment*: `MOD` twice in two runtime
test files, and `x` five times in
`research/nextgen-continuity-2026-09/a-line-evidence-window/A-P0-TCONTRACT-REVIEW-2/independent_probes.py`.
That is ordinary Python — rebinding a variable is not shadowing a
definition, and the first value is not dead code.  The rule the guards
pin is about DEFINITIONS, and both say so.

The two scans have deliberately different jobs, and the split is
measured rather than guessed.  Parsing every Python file in the
repository takes two to three minutes (133 s and 181 s on two runs), so
the CLI check reads the instrument and the whole-tree coverage lives in
the test suite, which runs it once.

### 2.2 The repository's own test total, derived and pinned

The verification window found a number in this report that no check
looked at (§13.10, item 4).  The results table states the repository
suite's size — the count in the `tests/` row of §8 — in a row whose
suite is a DIRECTORY, ``tests/``.  And ``suite_count_drift`` skips a
directory row, on the sound ground that a component suite's count is
*measured, not derived*: what ``unittest discover`` runs is what the
loader resolves, so it depends on what imports succeed and is not a
property of the source.

That ground is right for a component and wrong for the repository's own
suite.  **The repository's total IS derivable.**  It is the sum over
``tests/test_*.py`` of the ``test`` methods each file defines, and the
AST can count them exactly.  Three independent counts agree, measured
before the guard was written:

| Count | Agrees with the others |
|---|---|
| `ast` over `tests/test_*.py` | yes |
| `python -m unittest discover -s tests -p 'test_*.py'` | yes |
| `python -m pytest --collect-only tests` | yes |

(The agreement is asserted by a test rather than recorded here: a
number written in this section would rot exactly the way the report's
number did.)

So "derived" and "measured" are the same number here, which is what
lets the report state one and a guard check it.  `repository_total_drift`
now derives the total and holds the report to it, and reports the two
ways it can be unable to: a report that stops stating the total, and a
test file that does not parse.  Both are failures of the check's
premise, and a check whose premise has failed must say so rather than
pass quietly.

The counting rule is itself a copy that could drift, so it is pinned
too: the derivation's file pattern is asserted against the pattern
``.github/workflows/test.yml`` actually runs with.  A change to the
workflow's pattern would otherwise leave the derivation counting a
suite CI does not run.

### 2.3 A control that failed as an ERROR, not a FAILURE

The same window found a diagnostic that was weaker than it needed to be
(§13.10, item 5).  The duplicate guard's coverage control compares the
scan's file list against git's index, and it did so with
``check=True``.  ``git ls-files`` exits 128 outside a repository, so the
call raised ``CalledProcessError`` — and under the runner CI uses for
that file (``python -m unittest``) that is reported as an **ERROR**, not
a FAILURE.

The assertion was sound; git's index is the right thing to compare
against.  But an error aborts a test file's accounting in a way a
failure does not, and the message the reader saw was a subprocess
traceback where a sentence should be.  The control now makes the git
call explicit and turns its failure into an assertion that says what
is missing:

```
the coverage control needs git's index, but `git ls-files` failed in
/tmp (exit 128): ['fatal: not a git repository ...']
This control compares the scan against the files the repository tracks,
so it cannot run outside a git repository.
```

The control is unchanged in substance — it still compares the scan
against what the repository tracks — and it now FAILS where it used to
ERROR.  The tests that prove it run the control's own code path against
a directory that is deliberately not a repository, and assert the
exception type explicitly, so a regression to the old behaviour fails
rather than passing.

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
pruning (`research/agent-text-ablation-2026-12/textsets/`).  If the
conditions read the live files, the audit's own step 2 would change the
experiment halfway through it, and the three arms would no longer differ
only in the text that was measured.

The snapshot is byte-identical to commit `cfd554fb` (`B173 agent-text-checks:
let the canonical list be the authority, not the prose`), the last commit
before any pruning: 4625 bytes for `CLAUDE.md`, 12364 for the
security-audit skill, 2741 for northstar-batch and 2153 for
northstar-verify.  Those are the sizes the audit's own pruning report
quotes as the "before" numbers, so the arm the experiment measured and
the arm the report describes are the same text.

That commit is named because it is the one a reader can actually check.
An earlier version of this sentence named `80d8eef6` (`test(skills):
cover the verified skill read path`), which carries the same four blobs
— the snapshot is byte-identical to it too — but which lives on another
branch and is **not in this branch's history**.  A delivery bundle
carries one branch's history, so in the clone the parent receives the
named commit does not exist, and the two guards that verify this
paragraph against history (`pruning_before_drift` and
`pruning_breakdown_drift`) reported "the report names no commit" and
failed.  The claim was true and the suite was red: the difference
between the two is exactly the kind this audit keeps finding — a
number, or a name, that is right about the tree it was measured in and
wrong about the commit it ships with.

| Condition | Instructions | Bytes | Tokens |
|---|---|---|---|
| **A-full** | root instructions + skill catalogue | 5853 | 1456 |
| **B-domain** | skill catalogue only | 1226 | 306 |
| **C-minimal** | one paragraph, no skills | 240 | 60 |

### A host constraint that applies equally to all three

> **CORRECTED 2026-12-11.**  This section originally said the host's
> kernel has no `CONFIG_SECCOMP_FILTER`.  That was **wrong**, and it was
> the kernel's name being blamed for a bug in the probe.  Measured on
> this host: `/boot/config-$(uname -r)` says `CONFIG_SECCOMP_FILTER=y`,
> and `prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, <a valid BPF
> program>)` returns **0** -- seccomp filter mode works here.
>
> The real cause was in the runtime's own probe: it wrote the filter to
> a temporary file and passed the fd to bubblewrap **without rewinding
> it**, so bubblewrap read the program from the fd's current offset --
> which was EOF -- got zero bytes, and `prctl(PR_SET_SECCOMP)` failed
> with EINVAL.  The probe then reported "the kernel cannot do seccomp",
> and the runtime's fail-closed path refused every Shell call:
>
> ```
> bwrap seccomp was requested but its live filter probe failed;
> refusing to run without the configured syscall boundary
> ```
>
> The fix is one line (`seek(0)`) in
> `components/northstar-agent-runtime/tools/os_sandbox.py`, and it is
> what lets the repository's own suite run green.  The measurement
> below was taken with the layer off; the recorded runs are unchanged.

The claim this section made -- that the kernel cannot do seccomp -- was
**the probe's bug wearing the kernel's name**.  What the recorded runs
actually met was bubblewrap failing to install a filter it was handed
**zero bytes of**, because the fd was not rewound:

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

### Five harness bugs that looked like model failures

The first runs of the ablation all scored **0.0**, with the subtype
`error_postconditions_failed`.  That reads like "the model could not do
the task", and it would have been the easiest thing in the world to
publish that as a finding — that the full instructions hurt.  It was
false.  The transcripts showed three separate harness bugs, a fourth
turned up later in the scorer, and a fifth in the catalogue:

1. **`max_output_tokens` truncated the turn.**  `sdk.RunOptions` defaults
   to 4096, and `loop.py` passes it as the request's `max_tokens`, which
   **overrides** the provider's own limit (`request.max_tokens or
   self.max_tokens`).  The turns that hit the ceiling ended with
   `stop_reason=max_tokens` and their tool call was dropped — so the
   model could never reach `SubmitPlan`, and every run failed
   identically.  Fixed at 16384.
2. **The allow-list omitted the code-task tools.**  `allowed_tools`
   decides what the permission gate auto-approves; a list without
   `RepoMap`, `SearchCode`, `GitInspect`, `SubmitPlan`, `ApplyPatch` and
   `RunCheck` makes the code-task protocol unsatisfiable.
3. **The turn ceiling was too tight.**  25 turns was not enough to
   explore, plan, edit and verify; 40 is.

The lesson is the one the brief cares about: **a zero that is
reproducible across every condition is a harness bug, not a result.**
The check is to read the transcript — `stop_reason` on every assistant
turn says which.

After the three fixes the pipeline runs end to end: a run now explores,
plans, edits, verifies and is scored.  The first completed run opened
exactly four files (`NORTHSTAR_TASK.json`, `README.md`, `archive.py`,
`tests/test_contract.py`) and **no skill file** — the first real
leak-audit datum.

### A fourth bug: the scorer, not the model

The first run's score was recorded as **50.0** — public checks 1/1,
hidden suite failed.  Applying the same patch to the same fixture by
hand, the hidden suite **passed**.  The two disagreed, so one of them
was wrong, and the harness was.

The pack copies each hidden suite to `.northstar_evaluator` (underscore)
and the suite's own command looks for it there.  The harness copied it to
`.northstar-evaluator` (hyphen).  The suite file was never where the
command looked for it, so every hidden check failed — including the
checks that should have passed.

The damage this would have done is worth spelling out, because it is
worse than a crash.  A uniform 50-point haircut applied to every arm
**erases exactly the discrimination the experiment exists to measure**:
the public checks are visible to the model, the hidden suite is not, and
the gap between them is the whole point.  A scoring bug that flattens
both arms identically produces a clean, plausible, entirely fictitious
"the extra text made no difference" finding.

The fix is to use the pack's own `run_code_task_pack.EVALUATOR_DIR`
constant rather than a literal string.  The deeper fix is structural:
**the patch is the expensive artefact and the scoring is cheap**, so the
harness grew a `--rescore` path that recomputes every recorded run's
score from its saved patch.  A scoring bug now costs minutes to fix
instead of another full set of model runs, and every score in the
scorecard is recomputable from the artefact the run left behind.

The corrected score for that first run is **100.0**, not 50.0.

### A fifth bug: a catalogue the runtime would never emit

The catalogue the harness put in the system prompt named skills at
`.claude/skills/<name>/SKILL.md` and `skills/security-audit/SKILL.md`,
with `"source": "workspace"`.  The runtime's own skill discovery
(`skills.discover_skills`) scans **`.northstar/skills`** and nothing
else.  A skill in `.claude/skills/` — which is where this repository
keeps its own — is **never discovered**, never listed, and never offered
to a model.

So the harness was measuring a catalogue of three rows that a real run
would not have shown the model at all, at paths the model could not have
opened.  The runs were still valid — the model was still offered three
descriptions — but the catalogue was fabricated rather than
reproduced, and the byte counts did not describe the text a real run
carries.

The fix installs the snapshot's skills under `.northstar/skills/` and
names them there, so the catalogue is what
`skills.skill_listing` would actually emit, including its
`"source": "workspace:.northstar"`.  The arms' sizes move accordingly:
`A-full` 5803 → **5853** bytes (1444 → **1456** tokens), `B-domain`
1176 → **1226** bytes (294 → **306** tokens), `C-minimal` unchanged at
240.

A related bug sat in the leak audit itself.  `never_opened` matched the
catalogue's paths against the transcript's opens **by basename**, and
all three skills are called `SKILL.md` — so the moment the model opened
*one* skill, all three would have been marked opened and the audit
would have under-reported the very thing it exists to find.  It now
matches a shared basename on the skill's directory name instead.

Both bugs are of the same family as the first four: **the experiment
measured something the product does not do**, and only reading the
runtime's code rather than its documentation revealed it.  The rule for
the reader is the one this audit has used all along: when the harness's
story and the product's code disagree, the code wins, and the
difference is a bug until proven otherwise.

---

## 4. The scorecard

<!-- SCORECARD -->

Pre-registered rule, fixed before any run: **the larger text set is deleted unless its median score is at least 2 points above the smaller text set's median.**

| Condition | Runs | Median score | Mean | Public checks | Hidden suite | Per-test counts | Blind judge (median) | Instruction tokens |
|---|---|---|---|---|---|---|---|---|
| `A-full` | 6 | 100.0 | 100.0 | 6/6 | 6/6 | 2/2, 3/3; 2/2, 3/3; 2/2, 3/3; 2/2, 3/3; 2/2, 3/3; 2/2, 3/3 | 94.0 | 1456 |
| `B-domain` | 6 | 100.0 | 100.0 | 6/6 | 6/6 | 2/2, 3/3; 2/2, 3/3; 2/2, 3/3; 2/2, 3/3; 2/2, 3/3; 2/2, 3/3 | 94.0 | 306 |
| `C-minimal` | 6 | 100.0 | 100.0 | 6/6 | 6/6 | 2/2, 3/3; 2/2, 3/3; 2/2, 3/3; 2/2, 3/3; 2/2, 3/3; 2/2, 3/3 | 94.0 | 60 |

#### The finer measurement: the model's own tests

The score can only be 0, 50 or 100, so an arm that passes every command is indistinguishable from another arm that passes every command.  This is the count of the model's OWN tests -- the ones the fixture did not define -- which is the spread the score cannot show.  It is a SECONDARY measurement: the pre-registered rule is applied to the score, not to this.

| Condition | Runs | Model's own tests (median) | Range |
|---|---|---|---|
| `A-full` | 6 | 7.5 | 3-14 |
| `B-domain` | 6 | 7.0 | 3-14 |
| `C-minimal` | 6 | 4.0 | 0-15 |

#### The rule, applied

| Larger text set | Smaller text set | Larger median | Smaller median | Margin | Keep the larger? |
|---|---|---|---|---|---|
| `A-full` | `C-minimal` | 100.0 | 100.0 | 0.0 | **NO — prune** |
| `B-domain` | `C-minimal` | 100.0 | 100.0 | 0.0 | **NO — prune** |

#### Listed in the prompt, never opened

* `.northstar/skills/northstar-verify/SKILL.md`
* `CLAUDE.md`

### How to read it

Three numbers per cell:

* **score** — the automated score: public share × 50 + hidden × 50, from
  the task pack's own evaluator replaying the delivered patch.
* **judge** — an independent model's blind verdict on the transcript,
  with the condition name, the branch name, the commit SHA and the
  free-text notes stripped.  It is a *separate measurement*, not the
  score: the pruning rule is applied to the automated score, because
  that one does not need a judge to be reproducible.
* **opened** — the files the run actually opened, read from the
  transcript's tool-use records.  This is the leak audit: a document
  that was only *listed* in the system prompt cost its listing row and
  bought nothing.

### What "never opened" does and does not mean for the root instructions

`CLAUDE.md` appears in the never-opened list, and it would be easy to
read that as "the root instructions were worthless".  They were not
wasted: in the `A-full` condition the root instructions are **inlined
into the system prompt**, so the model had them in every turn whether or
not it ever issued a `Read`.  What "never opened" says about `CLAUDE.md`
is only that the model did not *re-read* the file from disk — which it
had no reason to, because it already had the text.

The leak audit is therefore informative about the **skill catalogue**
rows, where the body is reachable only by opening the file, and it is
not informative about the always-load text.  The two kinds of text cost
different things — a catalogue row costs a line, an always-load document
costs its whole body on every run — and the scorecard's table reports
the instruction-token cost precisely so the two can be told apart.

The verdict is the **median** over three replicates, and the rule was
fixed before the first run.

### Which documents were never opened

The brief asks for this list explicitly.  It is a list of documents the
model was *offered* and never *read* — not a list of documents that are
worthless.

| Document | Offered as | Opened | Cost per run |
|---|---|---|---|
| `.northstar/skills/northstar-batch/SKILL.md` (repo copy at `.claude/skills/northstar-batch/SKILL.md`) | catalogue row | 3/18 (all on `py-sec-001`) | one row |
| `.northstar/skills/security-audit/SKILL.md` (repo copy at `skills/security-audit/SKILL.md`) | catalogue row | 3/18 (all on `py-sec-001`) | one row |
| `.northstar/skills/northstar-verify/SKILL.md` (repo copy at `.claude/skills/northstar-verify/SKILL.md`) | catalogue row | **never** (0/18) | one row |
| `CLAUDE.md` | inlined into the system prompt | n/a — already in context | 1157 tokens |

**These are the counts from the re-run, after the harness fix** (section
4.1).  The pre-fix runs reported **0/18 for all three skills**, and that
number was the harness's, not the model's.

Four of the eighteen runs opened a skill, and **all four were on the
security task** (`py-sec-001-archive-path`):

| Run | Skills opened |
|---|---|
| `A-full` / `py-sec-001` / r1 | `security-audit` |
| `B-domain` / `py-sec-001` / r1 | `northstar-batch`, `security-audit` |
| `B-domain` / `py-sec-001` / r2 | `northstar-batch` |
| `B-domain` / `py-sec-001` / r3 | `northstar-batch`, `security-audit` |

No run on `py-bug-001-bounded-retry` opened a skill, in any arm.  So the
catalogue is not dead weight — it is **load-bearing on exactly the task
it was written for**, and the model reached for it 4 times in 6 attempts
when the task was the security one.  The `northstar-verify` skill was
never opened, which is unsurprising: no run in this experiment was
verifying a batch.

The paths are the ones the runtime emits (`skills.discover_skills` scans
`.northstar/skills`); the repository keeps its own copies elsewhere,
and section 3 explains why that matters.  Either way the answer is the
same, because the catalogue rows the runtime emits are the ones the
model opened.

`CLAUDE.md` is on the list for a different reason and needs the caveat
below: in the `A-full` arm it is *inlined*, so the model had its text
whether or not it ever issued a `Read`.  Its "never opened" entry says
only that it was never re-read from disk, which it had no reason to do.
It is also **always-load**, so it is not a file that could be "unreachable"
in the first place; the harness reports it as reachable by construction.

### The result, and what it does and does not say

Eighteen runs: two tasks × three conditions × three replicates.  Every
arm scored **100.0** on the automated check score, in every replicate.
Every arm's blind-judge median was **94.0**.  The pre-registered margin
was **0.0 points** in both comparisons, against a threshold of 2.

The rule, applied mechanically, says: **prune**.  The full instruction
set (1456 tokens) did not beat a single paragraph (60 tokens) by the
margin the rule requires.  It did not beat it at all.

**But the instrument had no dynamic range to lose.**  The score's
observed spread across all eighteen runs is **zero**: every run earned
every public check and every hidden check (2/2 and 3/3 in every case).
A metric pinned at its ceiling cannot show a difference between
conditions, no matter how large the difference in the underlying
quality is.  The 0.0 margin is therefore **a statement about the
instrument as much as about the text** — and reporting it as a clean
finding would be the exact mistake this audit was commissioned to
catch, in the one direction it was not looking for.

So the honest reading has two halves, and they point in opposite
directions:

* **The score cannot support a pruning decision.**  It is saturated, so
  it cannot discriminate.  The pre-registered rule's verdict of "prune"
  is applied, recorded, and reported — but a reader should treat it as
  *uninformative*, not as *evidence that the extra text is worthless*.
  The rule was pre-registered and it is applied mechanically; that is
  what pre-registration buys.  It does not buy a valid instrument.
* **The leak audit discriminates — and after the harness fix it
  discriminates in the *opposite* direction to the withdrawn finding.**
  It does not depend on the score varying, and it is now unambiguous:
  **four of eighteen runs opened a skill, every one on the security
  task.**

**What the leak audit shows.**  The files the runs *did* open are the
task statement, the module under test, the module's own test file, and
sometimes the README — plus, on the security task, the skill bodies.
The `C-minimal` arm opened `.gitignore` in **two** of its six runs
(`py-bug-001` r2 and `py-sec-001` r3), and no arm's skill opens can be
compared to another's because only the two catalogue-bearing arms had
skills to open.

**What the saturated score hides.**  The two tasks were too easy for
the pack's own evaluator.  Both are single-file Python tasks whose
specification is complete in the prompt, and the pack's hidden suites
are 3 tests each — enough to catch a wrong fix, not enough to separate
a good fix from a better one.  A measurement of "does this text help?"
needs a task where the text can change the outcome.  These two cannot.

And here the leak audit is the instrument that *did* see the text change
behaviour: on the security task, `A-full` reached for `security-audit`
in one of three replicates and `B-domain` reached for `northstar-batch`
in **all three**.  The catalogue changed what the model *did* even
though it could not change what the score *was*.  That is the
discriminating signal this experiment produced, and it points at the
catalogue as **worth keeping**, not worth deleting.

**What would make the experiment informative.**  Three changes, none of
them to the rule: harder tasks (the pack has 24, and its `py-build-*`
and `py-refactor-*` entries are harder than the two used here), a score
with headroom (the per-test counts already recorded alongside the
command-level score are the natural candidate — the model wrote 0 to 15
of its own tests per run, and that spread is real), and enough
replicates to matter.  The harness records all three; the runs did not
use them.  Section 4.2 reads that spread, and section 4.3 records the
twice it was lost.

**What this does not show.**  Two tasks are not a general claim about
agent text, and a saturated score is not a general claim about
anything.  What the experiment establishes is *bounded*: for tasks of
this shape, 1456 tokens of root instructions and a skill catalogue did
not measurably improve a score that could not have shown it either way.

The catalogue rows are **not** the clearest cost in the whole audit; the
re-run shows they were used on the one task they exist for.  What the
scorecard's table is for is to keep the root instructions apart from
them — see above.

### 4.1 The leak audit was measuring a broken instrument

The leak audit is the one measurement in this audit that was said to
discriminate where the score could not: *three skill bodies, eighteen
runs, zero opens*.  It was also the measurement that licensed deleting
the catalogue rows (section 5).

**It was measuring the harness.**  The skills were never in front of the
model.

The mechanism is one line of the runtime.  `sdk.run_code` does not run
the agent in the fixture directory.  It prepares an
`IsolatedCodeWorkspace`, which creates a **detached Git worktree from
the fixture's start commit**:

```python
_run_git(repository, "worktree", "add", "--detach", str(worktree), start_commit)
```

A worktree materialises the *commit*, not the working directory.  The
harness installed the skills after the pack's `prepare()` had made that
commit, so the installed skills were **untracked** — and therefore did
not exist in the worktree at all.

The evidence is in the runs' own bundles, and it says so without being
asked:

```json
"source_status": [
  "?? .northstar/skills/northstar-batch/SKILL.md",
  "?? .northstar/skills/northstar-verify/SKILL.md",
  "?? .northstar/skills/security-audit/SKILL.md"
]
```

and the `repository-snapshot.json` the run recorded — the tree the agent
actually saw — lists four files, none of them a skill:

```
.gitignore, NORTHSTAR_TASK.json, retry.py, tests/test_retry.py
```

All twelve A-full and B-domain runs are `DIRTY | 3` in exactly this way.
The six C-minimal runs are clean, because that arm installs nothing.

So the catalogue advertised three paths that did not exist in the
agent's workspace, and "zero opens" measured the plumbing, not the
model's curiosity.

**The fix.**  The installed skills are committed into the fixture's own
repository before the run starts, so the start commit carries them and
the worktree carries them.  The catalogue's paths are then the paths
the model can actually open — true by construction rather than by
assertion.

**The check that was missing.**  A reachability check now reads the
run's *own* `repository-snapshot.json` and records which of the listed
files were present in the agent's workspace.  The scorecard reports an
unreachable file separately from a file the model declined to open,
because those are different facts:

* **never opened** — the file was there, and the model did not read it.
  That is a finding about the model.
* **never present** — the file was advertised at a path that did not
  exist.  That is a finding about the harness.

**What this does to the audit's conclusions.**  The leak audit's finding
was **withdrawn** and the arms were **re-run** with the fix.  The
re-measured leak audit is in section 4: **four of eighteen runs opened a
skill, every one on the security task** — `security-audit` three times,
`northstar-batch` three times, `northstar-verify` never.  The score
saturation finding is unaffected: it is a property of the score, which
was saturated in every arm regardless of which files were reachable, and
the re-run reproduced it exactly (0 of 18 runs changed score on a
rescore from the saved patches).

It also affects one thing in section 5 that needs stating plainly: the
catalogue rows' deletion was licensed by "three bodies, eighteen runs,
zero opens", and that count was the harness's.  **The licence is
withdrawn.**  The re-run shows the opposite: the catalogue was reached
for, on the task it was written for, in two of the three arms.  What
the *inventory*'s licence still supports is narrower — a row nobody can
reach is a row that costs context and buys nothing — and it now has
nothing to attach to, because every listed row was reachable.

**One more harness defect, found on the way.**  The shipped harness put
`ROOT/.poteto-scratch` on `sys.path` — an untracked directory — so
`import ablation` and `import scorecard` resolved to a developer's
private copies rather than to the shipped ones.  A checkout without the
scratch tree behaved differently from one with it.  The harness now
imports from its own directory, and a test pins it.

**The re-run's own artefact.**  `runs/ablation.raw.json` now carries each
run's `reachable_skills` and `unreachable_skills`, and
`runs/ablation.json` carries the scorecard's `unreachable` and
`reachable_in_prompt` keys.  `unreachable` is **empty**: every listed
file was present in the agent's workspace in every arm that had it.  The
reachability check is therefore reporting the fixed state, not a
degenerate one.

### The one number that looks like a finding, and is not

Wall-clock differed sharply between arms, and the first reading was
"the extra text made the model slower": `A-full` median 1470s,
`B-domain` 233s, `C-minimal` 152s.

That reading is wrong, and the worker logs say why.  The three runs
differ in **which worker ran them and when**, and the timing follows the
worker's position, not the arm:

| Worker | Run 1 | Run 2 | Run 3 | Run 4 | Run 5 | Run 6 |
|---|---|---|---|---|---|---|
| w1 | 1504s | 1437s | 205s | 253s | 281s | 83s |
| w2 | 1389s | 1499s | 201s | 78s | 74s | — |
| w3 | 1563s | 1079s | 212s | 97s | 103s | 85s |

Every worker's **first** run is slow (~1400–1560s) and every later run is
fast (~74–281s), across all three arms.  The slow runs are contention:
three workers hitting the model channel at once.  `A-full` did not make
the model slow; it happened to occupy the first slot in all three
workers.

This is worth recording rather than discarding, because it is the same
shape of mistake as the harness bugs in section 3: **a pattern that
reproduces across every condition is a property of the experiment's
machinery, not of the thing under test.**  Wall-clock was not
pre-registered as a metric and it is not reported as a finding.

### 4.2 The finer metric: the score's escape route, and what it actually measures

The score saturated, and the audit says its escape route is the
per-test counts "already recorded alongside the command-level score".
They are recorded — in all eighteen runs — and they were **lost twice**
before they were recovered (section 4.3).  They are now the only
measurement in this experiment with any spread, so they get their own
subsection, and they are read carefully, because a metric with spread
is not automatically a metric with *meaning*.

**What it is.**  The count of the model's **own** tests: the test
functions the fixture did not define and the model added itself.  The
score can only be 0, 50 or 100 — public share × 50 plus hidden × 50 —
so two arms that both pass every command are indistinguishable.  This
count is not.  The per-arm figures are in the scorecard above, and the
check `tests/agent_text_measurements.py` holds that table to the
recorded runs.

The direction is the one the leak audit points at: **the arms given
more text wrote more of their own tests.**  Pooling the two
catalogue-bearing arms against `C-minimal`, the medians are 7.0 and 4.0,
and **both** of the `C-minimal` runs that wrote no tests at all are in
that arm, while neither catalogue arm contains one.  The minimum of the
catalogue arms (3) is above the minimum of `C-minimal` (0); the maximum
of `C-minimal` (15) is above **every** catalogue run.

That last fact is the one that keeps this a route rather than a result.
The two distributions overlap: `C-minimal`'s best run wrote 15 of its
own tests and the catalogue arms' worst wrote 3.  The medians order
the arms, but the ranges do not separate them, and a reader who is
shown only the medians would be told more than the data says.

**What it measures is not correctness.**  In all eighteen runs the
model's own tests **all passed** — `own_tests_passed` equals
`own_tests_total` every time.  So the metric counts *self-testing
volume*, not solution quality: it says how much a model chose to
verify its own work, which is a behaviour, not an outcome.  A model
that wrote fifteen tests and got the fix wrong scores the same on this
metric as a model that wrote fifteen tests and got it right.  The
pre-registered score, saturated as it is, at least measured whether
the answer was right.

**And the direction is not statistically significant.**  With six runs
per arm, a Mann–Whitney test on the pooled comparison gives
`A-full` vs `C-minimal` z = 0.88, **p = 0.38**; `B-domain` vs
`C-minimal` p = 0.34; `A-full` vs `B-domain` p = 0.75.  The medians
order A > B > C, but with three replicates per cell and two tasks,
**none of those comparisons reaches conventional significance**, and the
report must not dress a p = 0.38 as a finding.

**What it is therefore good for.**  It is a *route*, not a *result*:
it proves the instrument can be made to have dynamic range, and it
identifies the behaviour that moves — **how much a model tests its own
work**.  It is a secondary measurement and the pre-registered rule is
applied to the score, not to this.  Its direction is consistent with
the leak audit's (the arms with the catalogue reached for skills and
wrote more tests), which is worth something: two measurements pointing
the same way is stronger than one — but "pointing the same way" is not
"significant", and the two are not independent either, because both are
made by the same model on the same runs.

**What would settle it.**  A score that varies (harder tasks), and
enough replicates for the finer metric to carry its own weight — the
per-cell sizes here are six, and the medians are separated by three
tests.  The harness records both.

### 4.3 The finer metric was lost twice

The audit's stated route out of saturation was the per-test counts,
and the re-run did not carry them.

**The first loss was in the recording path.**  Each run's graded note
recorded **six** of the nine keys the grading produces — the four
public/hidden counts and the two failure lists — and the three finer
keys (`own_tests_passed`, `own_tests_total`, `model_tests_written`)
were simply not written.  The note was built by naming six keys, so a
partial note was indistinguishable from a complete one.

**The second loss was in the repair.**  A backfill script existed
precisely to recover this, and its skip condition was:

```python
if notes.get("graded"):
    continue
```

— that is, **skip any note that is present**.  A note with six of nine
keys is present.  The backfill was run over the re-run's eighteen runs
and repaired **none** of them, because the defect was invisible to it.
The skip condition is now *completeness* (`run_condition.missing_graded_keys`),
not presence.

**The fix and its non-vacuity control.**  `run_condition.GRADED_NOTE_KEYS`
names all nine, `_graded_note()` builds the note from that list and
**raises** if the grading produced no key — so a short note cannot be
written at all — and the backfill's skip condition reads completeness.
The control: the pre-fix recording path and the pre-fix backfill were
restored in a throwaway worktree with the new tests copied in, and **8
of 35 failed**; a direct probe of the pre-fix recording path in
isolation confirms it wrote a six-key note and dropped
`model_tests_written`.

**Why this is in the report rather than only in the commit.**  It is
the audit's own recurring failure mode, caught in the audit's own
instrument: *a presence check standing in for a completeness check.*  It
is now a test — `tests/test_agent_text_ablation_reachability.py`,
`GradedNoteCompletenessTests`, 8 tests, each shown able to fail.

**And the same failure mode, a third time, in this slice's own check.**
The drift check for the finer metric was written and shipped *broken*:
its regex required the report's claim to sit on a single line, while
the report wraps its prose at about 78 columns and puts a line break
inside the claim.  The check therefore **passed silently on the very
drift it was written to catch** — and the drift was real: the report
said the model wrote 0 to 21 of its own tests when the recorded runs
say 0 to 15.  Two defects compounded it: the check's section lookup
stripped only `4.`-shaped numbers, so it could not find a `###`
subsection numbered `4.2` at all, and a check whose pattern does not
match is indistinguishable from a check with nothing to say.  The
fixes are in `tests/agent_text_measurements.py`: the claim is matched
across whitespace, the claim is now **mandatory** (a report that
states no range is a problem, not a pass), the section lookup strips
`4.2`-shaped numbers, and the finer metric's per-condition table is
checked against the runs like every other number in the report.

**The generalisable form, and how many of them there are.**  Three times
in this audit, a check that looked like it was guarding something was
guarding nothing: a presence check standing in for a completeness check
(4.3), a regex that could not match the report's own wrapped prose, and
a section lookup that could not find the section.  The common shape is
**a check whose failure mode is silence**.

That shape was then found to be the *rule*, not the exception.  Every
check in `tests/agent_text_measurements.py` was pointed at a report
whose section had been renamed, and **ten of the eleven went quiet** —
they reported no problems because they had found nothing to look at,
which is exactly what a passing check reports.  One, `classification_drift`,
was already loud, because its table is read from a different path.

The fix is structural rather than per-check: **a missing section is now
a complaint.**  Every section lookup goes through one helper
(`_require_section`), every empty-table case is an error rather than an
early return, and every claim the report is supposed to make is
*mandatory* — a report that stops stating a number is a problem, not a
pass.  `SilentPassTests` then makes it permanent: it renames every
section the module reads and requires each check to complain.

The control: the pre-fix module was reconstructed from the fixed one,
with its silent returns restored, and pointed at the same renamed
report — **10 of 11 went quiet**, reproducing the defect.

This is the audit's own brief applied to itself.  The brief said: turn
recurring failure modes into tests or lint, not into new prose.  The
recurring failure mode here is *the check that checks nothing*, and it
is now a lint: a single test that would have caught ten silent checks
before they had a chance to hide a real drift.

---

## 5. What was pruned, and what was not

The brief's rule was: move the executable rules into CI first, then delete
the dead prose.  The moving came first, in section 2.  This is the
deleting.

| File | Before | After | Δ |
|---|---|---|---|
| `CLAUDE.md` | 4625 | 4487 | −138 |
| `skills/security-audit/SKILL.md` | 12364 | 11896 | −468 |
| `.claude/skills/northstar-batch/SKILL.md` | 2741 | 2671 | −70 |
| `.claude/skills/northstar-verify/SKILL.md` | 2153 | 2090 | −63 |
| **Total** | **21883** | **21144** | **−739** |

### The finding the measurement produced

**Converting prose into checks saved 739 bytes out of 21883 — 3.4%.**  An
earlier attempt saved only 519, because it replaced the deleted prose
with pointers to the checks.

This is the most useful thing the audit learned, and it is the opposite of
what the brief expected.  The reason is that a pointer is not free:

* `CLAUDE.md` lost three bullets — no version change, no tag or Release,
  never delete branches — totalling 216 bytes, and gained a paragraph
  naming the check that settles them, 90 bytes.  The prose is
  *replaced*, not *removed*.
* `northstar-batch` and `northstar-verify` each lost their duplicated iron
  rules.  A first attempt *replaced* them with a pointer to the check,
  and both files came out **longer** (2748 and 2233 bytes).  Deleting the
  duplication outright, with no pointer, is what actually shrinks them
  (2671 and 2090).

So the mechanical conversion of agent text into executable checks, done
for its own sake, buys almost nothing in context-window terms.  What it
buys is different and larger: the rules stop being *stated* and start
being *true*, and they cannot rot.  The token saving is not the argument.

The honest conclusion is therefore **not** "prune everything the machine
can check".  It is:

> Convert a rule into a check when the check is worth having.  Delete the
> prose only when the check's pointer is no longer than the prose it
> replaces.

By that rule, the two `northstar-*` skills' duplicated iron rules are
deleted outright, because the root instructions already carry them and CI
enforces them.  A pointer is the wrong shape there: it costs bytes and it
points at a check the agent has no reason to run.  The first attempt used
pointers and both files grew; the correction is the deletion.

### What was deleted, and what replaced it

* **`CLAUDE.md`** — the "No version changes", "No tags, no Releases, no
  publishing" and "Never delete branches" bullets, and the verification
  section's restatement of them.  Settled by `tests/agent_text_rules.py`:
  the version **string** compared at the batch's base, no tag at HEAD, no
  `.bundle` in the tree, and — the one the prose could not express — no
  batch commit that is an ancestor of `origin/main`.
* **`skills/security-audit/SKILL.md`** — the nineteen-name subsystem list
  and the nine-row boundary table.  The boundaries survive as an arrow
  list, because a hunter needs the names; the subsystems do not, because
  the skill no longer claims to carry them.  The canonical vocabulary
  lives in `tests/agent_text_vocabulary.py`, which settles that the
  modules it names exist on disk.
* **`.claude/skills/northstar-batch/SKILL.md`** and
  **`.claude/skills/northstar-verify/SKILL.md`** — the iron rules that
  duplicate the root instructions, deleted outright rather than pointed
  at.

### The check that had to change first

The vocabulary check originally required the skill's prose to name every
subsystem and every boundary.  That is the right rule while the prose
carries the list, and it is the *wrong* rule once the pruning removed it
— the check failed on its own pruning, which is how a check earns deletion.

So the authority was inverted: **the canonical list in the module is the
authority.**  The prose may carry the list or point at the module; if it
carries the list, the two must agree in both directions, and a boundary
the prose names is compared by slug whether the prose writes it as an
arrow list or as a numbered table.  This is in `cfd554fb`, before the
pruning in `2138fff8`.

### What was not pruned

* **The attack classes.**  The sixteen names and their one-line
  definitions are what a hunter looks for.  They are irreducible: no
  check can tell a model what to hunt for.
* **The skill's method** — the six phases, the operating modes, the
  verdict schemas.  The schemas are checked; the method is not.
* **The root instructions' irreducible core** — what the project is, how
  to work in it, what to do when the tools disagree with the brief.

### What the ablation's verdict licenses deleting, and what it does not

The brief's step 4 is: *delete everything that failed the pre-registered
rule*.  The rule's verdict is "prune" — for both `A-full` and
`B-domain` against `C-minimal`.  Taken at face value that would delete
the whole agent-facing text, on the strength of a metric that was pinned
at its ceiling for all eighteen runs.

**So the verdict is recorded and the deletion it licenses is scoped to
what the measurement actually supports.**  After the re-run, the verdict
licenses **nothing** that this audit has not already licensed by the
inventory, and the one thing it previously licensed is now **withdrawn**:

**Withdrawn — the catalogue rows.**  The licence used to be "three skill
bodies, eighteen runs, **zero opens**".  That count was the harness's
(defect in section 4.1), and the re-run measured the opposite: **four of
eighteen runs opened a skill**, all on the security task, with
`northstar-batch` opened in **three of three** `B-domain` replicates of
that task.  A catalogue the model reaches for is not dead weight, and
the evidence now says to keep it.

**Licensed — the skill bodies, on the inventory's grounds, not the
ablation's.**  The bodies are on-read: a run that never opened one paid
only its row.  Deleting a skill body would remove the method a security
review needs, on the strength of a measurement that never showed the
body helping or hurting.  That is not pruning; that is deleting the
product's capability because the experiment could not measure it.

**Licensed — the catalogue's *reachability* requirement.**  The
inventory's licence — a row nobody can reach is a row that costs context
and buys nothing — survives as a *property the harness must maintain*,
and it is now a check: the scorecard reports `unreachable` separately
from `never_opened`, and the re-run's `unreachable` is empty.  That is
the licence's proper form.  It is a constraint on the harness, not a
licence to delete rows.

**Not licensed — the root instructions.**  `CLAUDE.md` is always-load:
its text is in every context window whether or not the model reads it
from disk.  The leak audit says nothing about it, because "never
re-read a file whose text you already have" is not a cost.  And the
score that would have to justify deleting it is saturated — in the
re-run too, to the run: 0 of 18 changed score.  Deleting the root
instructions on this evidence would mean deleting the project's goal
statement, its working habits and its conflict-resolution rule — the
irreducible core section 1 measured at **85.6% of the tree's bytes** —
because an instrument that could not see anything said nothing.

**What a re-run on a task with headroom would have to show** for the
root instructions to be prunable: the `A-full` arm's median beating
`C-minimal`'s by the pre-registered 2 points, on a score that actually
varies.  The harness records the per-test counts that would serve as
such a score, and the pack has 22 tasks this experiment did not use.

**What the finer metric adds to that.**  Section 4.2 measured the
finer metric on the re-run's arms, and it is the one measurement with
spread — but it is a measure of self-testing behaviour, not of
solution quality, and its direction is not significant at this sample
size (p = 0.38).  So it does **not** license the root instructions'
deletion either, and it does not license the catalogue's.  What it
does is narrow the *question* the next run has to answer: the
interesting thing to measure is not "did the model pass?" — every arm
passed — but **"how much did the model verify its own work, and did
that depend on what it was told?"**  That is a sharper question than
the one the saturated score was asked, and it is the one the next run
should be built to answer.

**What was deleted in this slice** is therefore the prose the checks
replaced (section 5's 739 bytes) — a deletion the *inventory* licenses,
by the per-line classification, and one that does not depend on the
saturated score at all.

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

**The score saturated, and that is the experiment's biggest limit.**  All
eighteen runs earned every public check and every hidden check, so the
metric's spread across the whole experiment is zero.  A rule applied to
a metric with no dynamic range produces a number without information.
The verdict is recorded because the rule was pre-registered, and it is
reported as uninformative because the instrument was.

**The tasks are small.**  Two tasks from the offline code-task pack, one
security and one bug fix, each with a hidden suite.  They are real
tasks with objective scores, and they are what the brief asked for; they
are not a sample of the repository's whole work.  A result here is a
result about *these* tasks — and these two turned out to be easy enough
that the pack's own evaluator could not separate the arms.  The pack has
22 more; the `py-build-*` and `py-refactor-*` entries are the ones a
re-run should use.

**Three replicates cannot separate a small effect from noise.**  The
rule was written to be honest about that: a median over three runs is a
weak instrument, and the rule's 2-point margin is large on purpose.

**The finer metric has spread, and the spread is still too small to
carry a conclusion.**  Six runs per arm, two tasks, medians separated
by three tests: the pooled comparison of `A-full` against `C-minimal`
gives p = 0.38.  Two further limits are properties of the metric
itself, not of its sample size.  It counts **self-testing volume**, and
in every run the model's own tests passed — so it is a measure of
behaviour, not of whether the answer was right.  And it is not
independent of the leak audit: both are made by the same model on the
same runs, so their agreement is weaker evidence than two independent
instruments agreeing would be.  Section 4.2 states the whole of this;
the summary is that the metric is a **route**, and the experiment has
not yet been driven along it.

**The judge is a separate measurement, not the score.**  `blind_judge.py`
strips the condition name, the branch name, the commit SHA and the free
-text notes before grading.  The score that the pruning rule is applied
to is the automated one, because it does not need a judge to be
reproducible.  The judge's own spread was small too (90–97), which is
consistent with the score's: nothing distinguished the arms.

**The leak audit measures opens, not usefulness — and reachability, not
either.**  A file that was opened is a file a model wanted; a file that
was present and never opened is a file that cost its listing row and
nothing else; a file that was **not present** is a finding about the
harness and no finding about the model at all.  The withdrawn "zero
opens" was the third case, read as the second.  The scorecard now
reports the three separately, and the re-run's `unreachable` list is
empty — which is the state the harness is supposed to be in.

**The catalogue paths are correct in the re-run.**  The pre-fix runs put
the catalogue's skills at the repository's own paths and were **rewritten
afterwards** to the paths a real run carries, with the rewrite asserting
that the descriptions the model actually read were byte-identical before
it wrote.  The re-run does not need that rewrite: the harness installs
the skills under `.northstar/skills/` and names them there from the
start, so the recorded runs' `installed_skills` and `listed_skills` are
already the runtime's own paths, and the opens recorded against them
are opens of the paths the model was actually offered.

The consequence for the finding is checked: the arms' sizes move from
5803 to 5853 bytes and from 1176 to 1226, and the leak audit's answer
changes with them — not because of the paths, but because the re-run put
the files where the catalogue said they were.

**Every score is recomputable from the artefact.**  The delivered patch
is kept with each run, and the harness can re-score every recorded run
from it.  That is what caught the fourth harness bug, and it is also the
audit's answer to "can a reader check this?": a reader with the patches
and the task pack can reproduce the scorecard without spending a single
model run.

The harness itself ships, in
`research/agent-text-ablation-2026-12/` — the task specs, the run
driver, the merger, the scorecard, the blind judge, the transport, and
the pre-pruning text snapshot the conditions are built from.  A report
whose measurement cannot be re-run is an assertion, not a measurement.

---

## 8. Test results

| Suite | Result |
|---|---|
| `tests/` (repository documentation, 518 tests) | **518 pass, 0 fail** |
| `components/northstar-agent-runtime` | 21593 tests, **3 failures, 0 errors** — 23 fewer than the base commit's 14+12, and **no new failures** |
| `tests/agent_text_vocabulary.py` | OK — 19 subsystems, 9 boundaries, 16 attack classes |
| `tests/agent_text_rules.py` | OK |
| `tests/agent_text_measurements.py` | OK |
| `tests/test_agent_text_ablation_reachability.py` | OK — 35 tests |
| `tests/test_agent_text_measurements.py` | OK — 99 tests |
| `tests/test_agent_text_inventory.py` | OK — 22 tests |
| `tests/test_agent_text_rules.py` | OK — 12 tests |
| `tests/test_agent_text_vocabulary.py` | OK — 10 tests |
| `tests/test_duplicate_definitions.py` | OK — 18 tests |
| `make bench` | budget 3/3, denial 26/26, injection 11/11, metrics 121/121, redteam 8/8 — **169/169, all tracks clean** |

The runtime component suite is **not green**, and did not become red
here.  It reports **3 failures and 0 errors** at this branch's HEAD,
against **14 failures and 12 errors** at the base commit `1be3b896` in a
detached worktree.

That difference is a **result**, not a baseline, and it is this slice's:
the runtime suite was a *control* for most of the batch, and this slice
changed files under `components/` for the first time.  It accounts for
**23 of the 26** items:

| | base `1be3b896` | this HEAD | delta |
|---|---|---|---|
| failures | 14 | 3 | **−11** |
| errors | 12 | 0 | **−12** |
| total items | 26 | **3** | **−23** |

**There are no new failures.**  The 3 remaining are the *identical 3
items* in both trees, verified by diffing the failure NAMES rather than
counting them: the base's 27-name list minus this HEAD's 3-name list is
24 fixed and 3 shared, with **0 names on the HEAD side that the base
side does not have**.  They are the three `r8` commit-attribution tests,
and §8.1 below says exactly why they are out of scope.

**A note on the base measurement, because the two runs saw different
hosts.**  The base's 27 names were recorded on a host where the `regex`
package was NOT installed, and the `regex`-guarded tests failed there
for that reason.  With `regex` installed, those three pass on the base
too — so the base's *code* is not what was broken; its host was.  Three
more of the base's names (`test_concurrent_renders`,
`test_thread_safety`, `test_a_compaction_offloads_before_it_summarises`)
are **load flakes**: they fail in a suite under this host's load and
**pass in isolation** on the base, which is why they are not counted as
fixed and not claimed as fixed.  The comparison is therefore stated
against the recorded base list, and the four names whose status depends
on the host are named here rather than folded into the headline.

Four defects account for the 23 fixed items, and each one is a defect in
the repository rather than a limitation of the host:

1. **The seccomp filter fd was never rewound** (round 4).  One line in
   `components/northstar-agent-runtime/tools/os_sandbox.py`: bubblewrap
   reads the BPF program from the descriptor's *current offset*, so
   without `seek(0)` it read zero bytes, `prctl(PR_SET_SECCOMP)`
   returned EINVAL, and the runtime's fail-closed path refused the run.
   This was the cause of 15 items.
2. **The bench's own live legs were stopped by the Shell gate**
   (round 5).  Five live-privilege legs used shell constructs
   `bash_parser` denies by design — a literal TAB, a `for` keyword, a
   heredoc — so the gate stopped the command before the sandbox ran and
   the leg reported "required path missing", a detail that reads like a
   host limitation and is not one.  The gate was NOT relaxed; the
   bench's commands were rewritten to be legal.  This is the
   repository's own baseline defect **D-3**, recorded in
   `docs/design/baseline-attribution.md` and never fixed.
3. **A test fixture wrote to a shared `/tmp` path** (round 5).  Two
   `test_sessions` tests wrote `/tmp/outside.jsonl` — a fixed,
   machine-wide path — so any other file there made the write fail with
   `PermissionError`, and the tests ERRORED rather than failed.
4. **The `json-schema` extra's halves were conflated** (round 5).  Four
   guarded tests need `regex` as well as `jsonschema`, but the guard
   named only `jsonschema`, so on a host with one and not the other they
   did not SKIP — they RAN and FAILED.  A guard that names only half of
   the extra it means is a guard that fails open.  The CI job also
   installed neither half, so those guards SKIPPED in the pipeline.

So the whole diff is `CLAUDE.md`, the two skill trees (the `.claude` skills
and the `skills/` copy), the CI workflow, the report, the audit's own
tests, the ablation harness under `research/`, the delivery-seal tool
under `scripts/`, the Semgrep ruleset under `.semgrep/`, `.clusterfuzzlite`, `build-constraints.in`, `build-constraints.lock`, `fuzz/`, `hex/`, `kernel/`, and **41 files
under `components/`** — the seccomp probe fix, the bench's five live legs,
the two session-symlink tests' fixture and its new regression test, the
`json-schema` skip guards with their new regression test, the Landlock
loader's fail-fast report with its regression test, the DSSE
pre-authentication encoding's byte-length fix with its conformance test,
the long-horizon harness's shell removal with its two test files, and the
audit's isolation-class work — the sandbox's class resolution, the
runtime's construction-time and call-time refusals, the CLI's
`--sandbox-isolation` flag, and their tests —
all of
which this slice made.  So the runtime suite is no longer purely
a control, and the report says so rather than leaving the old claim
standing.  The checks that enforce the scope claim
(`component_diff_drift` and `diff_scope_drift`) fire on the old wording,
which is the point: they are claims about the diff, and the diff
changed.

### 8.1 The three remaining failures, and why they are out of scope

The 3 remaining runtime failures are **identical in both trees** — the
same 3 test names fail at the base commit `1be3b896` and at this HEAD.
That was checked by diffing the failure *names*, not by comparing
counts, because a count cannot tell a fixed failure from a renamed one.

| Test | What it asserts |
|---|---|
| `test_r8_commit_attribution.py::CommitSubjectRuleTests::test_every_slice_owns_a_commit_the_referee_can_find` | every `b173-*.files` manifest in `$HOME` has a commit in this branch's history whose subject names the slice |
| `test_r8_commit_attribution.py::CommitSubjectRuleTests::test_a_slices_own_commits_carry_every_manifest_file` | the same, for the files each manifest names |
| `test_r8_tests_ran_ownership.py::FilterSemanticsTests::test_the_manifest_named_test_file_is_not_the_only_thing_kept` | the referee filter keeps every test file any manifest names |

All three fail for the same reason, and the reason is **not in this
branch**:

* The r8 test files are **not in `main` at all** — `git ls-tree -r
  --name-only main | grep r8` returns nothing.  They exist only in the
  base commit and in this branch, because the base commit carried them.
* The three failures are about the ten "invisible" slices —
  `agent-authorization-boundary`, `bughunter-finding-gate`,
  `compaction-loss-bench`, `completion-proof`,
  `constraint-survival-registry`, `memory-provenance-axis`,
  `northstar-expand-search`, `northstar-expand-search-round2`,
  `refusal-hold-chain-close`, `state-transfer-audit`.  Each one's work
  lives on a **sibling branch** (`batch-173-completion-proof`,
  `batch-173-northstar-expand-search-round2`,
  `batch-173-memory-provenance-axis`,
  `batch-173-compaction-loss-bench`, `submission-window/…`), and this
  branch contains none of them.  `git merge-base --is-ancestor` confirms
  none of those branches is an ancestor of this HEAD.
* The third failure names a file, `components/northstar-agent-runtime/
  tests/test_agent_boundary.py`, that **does not exist in this tree at
  all** — it exists only on those sibling branches.

So these tests are asserting a property of the *batch as a whole* — that
every slice's work is reachable from the referee's branch — against a
branch that deliberately holds one slice.  They are the **referee's**
checks, running in the wrong place.  Fixing them here would mean
either merging five sibling branches into this one (which is the
parent's job, and which this branch's brief forbids) or weakening the
assertion (which the brief forbids, and which would be exactly the
"make the failure disappear" move this audit exists to catch).

They are therefore **classified out of scope, not fixed and not
hidden**.  The evidence is that `git diff --name-only 1be3b896 HEAD`
touches **no `r8` file at all** — this slice changed nothing these
tests examine, and they failed identically before it started.

The bench's six failures at the base — `denial.seccomp_filter_live_on_process`,
`denial.seccomp_payload_cannot_loosen`, `metrics.capdrop_deny_all_live`,
`metrics.capdrop_escalation_eperm`, `metrics.capdrop_payload_cannot_loosen`
and `redteam.context_stale_approval_not_replayable` — are **all fixed**,
and the bench is now **169/169 with every track clean** (budget 3/3,
denial 26/26, injection 11/11, metrics 121/121, redteam 8/8).

All six were the same class of thing, and the class was wrong: a
**live-privilege leg** whose required artefact the host never produced,
so the case reported "required path missing".  The detail read like a
host limitation.  It was not one.  Every one of the six commands was
stopped by the runtime's own `bash_parser` gate before the sandbox ran,
because the command used a construct the gate denies by design — a
literal TAB, a `for` keyword, a heredoc.  The commands were rewritten to
be legal; the gate was not relaxed.  A new test,
`tests/test_bench_commands_are_gate_legal.py`, checks every bench command
against the gate the bench runs behind, and pins the two hostile payloads
the gate is *supposed* to deny, so a fix that made every command legal
could not pass.

**The one failure in `tests/` is now FIXED, and its cause was not this
slice's.**  It was
`test_code_task_pack.CodeTaskPackTests::test_northstar_delivered_patch_passes_clean_fixture_evaluation`,
and it failed identically in a detached worktree at `1be3b896`, this branch's base commit, before any
audit commit.  So it was pre-existing
relative to this slice — but it was a **real defect in the repository**,
not a host limitation, and this slice found it.

Its mechanism was the probe bug described above: the runtime's seccomp
capability probe handed bubblewrap a filter fd it had not rewound, so
bubblewrap installed nothing, `prctl(PR_SET_SECCOMP)` returned EINVAL,
and the runtime's fail-closed path refused the run.  The refusal itself
was correct behaviour — the runtime must not run a command without the
syscall boundary the operator configured — but the *reason* it gave was
a false statement about the host, and the boundary it claimed was
unavailable was available all along.

The fix is one line in
`components/northstar-agent-runtime/tools/os_sandbox.py`: rewind the
filter fd before handing it to bubblewrap.  With it, the probe passes,
the boundary is enforced, and `tests/` is **green**.

**That failure's result used to depend on test ORDER, and does not
any more.**  The ablation harness disabled the seccomp layer by
monkey-patching `sdk._build` **at import time**, so any process that
imported the harness had seccomp disabled for the rest of its life —
including this repository's own test suite.  The test above failed on a
clean tree and passed when the harness happened to be imported first.
The override is now scoped to the runs that ask for it and is restored
afterwards, so the harness leaks nothing into the process that imports
it.  The result is now the same whatever the order — and green.

The other seven component suites — `northstar-codex-sidecar` (53),
`northstar-egress-sidecar` (57), `northstar-run-contract` (54),
`northstar-run-evidence` (94), `northstar-host` (37),
`northstar-durable-run` (231) and `northstar-agent-interop` (67) — are
**all green** at this branch's HEAD.  The diff touches none of them.

The claim about what the diff touches is itself a check:
`tests/agent_text_measurements.py` reads the base commit the report names
and diffs it against HEAD, and requires every top-level area the diff
touches to be named in this section.  A report that says "the component
suite is a control" is only worth saying if the control is real — and
when this slice made the diff touch `components/` for the first time,
the check fired on the report's old wording and the wording had to
change.  That is the check working, not the check being relaxed: it now
requires `components/` to be named, and it fails if the diff touches an
area this section does not mention.

**A count in the scope claim is a claim too.**  The re-worded clause
still said "**four files under `components/`**" when the diff touched
seven — a hand-typed number in prose, which is the exact defect class
this audit exists to catch, committed by the very check that was added
to catch it.  `component_scope_count_drift` now DERIVES the number from
`git diff --name-only <base> HEAD -- components/` and holds the clause
to it.  Two failures of the premise are reported rather than passed
quietly: a scope clause that states no count at all, and a report that
names no base commit.

**Two more hand-typed numbers, found and fixed.**  The sweep over the
report's own numbers found two that were wrong and unguarded.  The
results table's row for the check script claimed "52 tests" — the wrong
number, and the wrong *file*: `tests/agent_text_measurements.py` is the
check script, which has no test methods at all, not the test file that
exercises it.  And §4 said the conditions are built from
`.poteto-scratch/textsets/` — the audit's untracked scratch tree, which
is not in the delivery — while the harness reads the shipped snapshot
under `research/agent-text-ablation-2026-12/textsets/`.

Both are now checked.  `suite_count_drift` recomputes every
per-suite test count in the results table by parsing the test file, and
`snapshot_path_drift` reads the snapshot path out of the harness's own
source and requires the report to name the same one.  The harness is
read, not trusted: a check that hard-coded the expected path would be
checking its own constant.

The COMPONENT suite's 21593 is deliberately **not** recomputed this
way.  What `unittest discover` runs is what the loader *resolves*, and
resolution depends on imported base classes and on what imports
succeed — so it is a measurement, not a property of the tree, and a
check that pretended to derive it would be asserting something it
cannot know.  The verification window re-measures it instead.

**Three more, from the same sweep.**  The pruning table's `before`
column was a claim about a commit that nobody checked — `after` was
checked against the working tree and `before` was hand-typed.
`pruning_before_drift` recomputes every before-size from the commit
the report names.  The prose's byte breakdown — "the three bullets
totalled about 130 bytes" — was wrong by two thirds; the bullets total
216 and the pointer paragraph is 90, and `pruning_breakdown_drift`
recomputes both from the diff.  And the report's enumeration of what
the diff touches omitted the CI workflow and the `skills/` copy;
`diff_scope_drift` derives the areas the diff touches and requires each
to be named.

Finally, the scorecard's **blind-judge and instruction-token columns**
were read by no guard at all: the run count, median and mean were
checked against the runs, and these two were verified by hand and then
left to rot.  `scorecard_columns_drift` recomputes both from the runs
— the judge medians from the scores the runs carry, the token costs
from what the harness recorded, with a spread across an arm's runs
itself a problem, because the arms differ only in their text.  The
judge score is a measurement by another model, so the check does not
re-run the judge; it checks that the report's copy matches the
artefact the judge wrote.

---

## 9. Files

| Path | What it is |
|---|---|
| `tests/agent_text_inventory.py` | The inventory and the claim classifier. |
| `tests/test_agent_text_inventory.py` | Its tests. |
| `tests/agent_text_vocabulary.py` | The security-audit skill's vocabulary check. |
| `tests/test_agent_text_vocabulary.py` | Its tests. |
| `tests/agent_text_rules.py` | The root instructions' executable rules. |
| `tests/test_agent_text_rules.py` | Its tests. |
| `tests/agent_text_measurements.py` | The audit's own stated numbers, checked against the tree. |
| `tests/test_agent_text_measurements.py` | Its tests. |
| `tests/test_agent_text_ablation_reachability.py` | The harness's skill-reachability instrument: that the catalogue's paths exist in the agent's workspace, and that the harness leaks nothing into the process that imports it. |
| `tests/test_duplicate_definitions.py` | The repository-wide rule that no module defines the same top-level name twice, and the coverage assertion that keeps it over the whole tracked Python surface. |
| `research/agent-text-ablation-2026-12/` | The ablation harness and the pre-pruning text snapshot. |
| `research/agent-text-ablation-2026-12/runs/ablation.raw.json` | The eighteen recorded runs, with each run's patch. |
| `research/agent-text-ablation-2026-12/runs/ablation.json` | The scorecard the runs produce. |
| `tests/test_ci_installs_test_extras.py` | The guard that the CI job installs the extra its own skip-guards require, and that the runtime component's own dependencies stay empty. |
| `.github/workflows/test.yml` | The "Agent-text checks" CI step. |
