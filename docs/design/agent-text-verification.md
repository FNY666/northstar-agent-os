# Verification report — batch-173 agent-text work

**Window 2 (verification), 2026-12-10.**  This is an independent
verification of the batch-173 agent-text slices (ablation, audit,
docbuild) at commit `d4f48109`; the six fixes it produced are committed
on top as `d4a23ed8`.  It is not a slice and it implements no
new feature: it ran the suites, checked the report's stated numbers
against the tree and the recorded runs, and fixed what was wrong.

> **§1 through §13 are the first pass and are HISTORICAL.**  Their
> numbers (401 repository tests, 163/169 on the bench, 14F+12E in the
> runtime) are what that pass measured at the commits it names.  They
> are kept because a verification report that deletes its own history
> cannot be audited.  **§14 is the current pass** and it supersedes
> them: the repository suite is **485 tests, 485 pass**, the bench is
> **169/169**, and the runtime is **21,546 tests, 3 failures, 0
> errors**.  Where a §1–§13 number differs from §14, **§14 is right
> and §1–§13 is stale** — and each such case is listed in §14.8.

Every number below was measured, not assumed.  Where a figure is
attributed to the report, it was read out of the report and then
independently recomputed.

---

## 1. What was run, and what it said

| Suite | Command | Result |
|---|---|---|
| Repository documentation | `cd tests && python3 -m unittest discover -s . -p 'test_*.py'` | **401 tests, 400 pass, 1 fail** |
| Runtime component | `cd components/northstar-agent-runtime && python3 -m unittest discover -s tests` | **21531 tests, 14 failures, 12 errors** |
| `northstar-codex-sidecar` | `python3 -m unittest discover -s tests` | **53 tests, OK** |
| `northstar-egress-sidecar` | same | **57 tests, OK** |
| `northstar-run-contract` | same | **54 tests, OK** |
| `northstar-run-evidence` | same | **94 tests, OK** |
| `northstar-host` | same | **37 tests, OK** |
| `northstar-durable-run` | same | **231 tests, OK** |
| `northstar-agent-interop` | same | **67 tests, OK** |
| TypeScript face | `make ts-test` (node v22.23.4) | **60 tests, 60 pass, 0 fail** |
| Governance bench | `make bench` | `budget 3/3, denial 24/26, injection 11/11, metrics 118/121, redteam 7/8` — **163/169, 6 failed** |
| Doc build | `python3 tests/docbuild.py verify` | **OK** — 8 components, 1167 modules, 215 markdown files † |

### The failure set is a baseline, not a result

Every failing suite was re-run against a **detached worktree** so the
comparison is against a different tree, not a different moment.

| Failing suite | `main` (`2db42e93`) | base `1be3b896` | HEAD `d4f48109` | HEAD `d4a23ed8` (this window) |
|---|---|---|---|---|
| runtime component | 14F + 12E over **18703** | 14F + 12E over **21531** | 14F + 12E over **21531** | 14F + 12E over **21531** |
| repository `tests/` | 1F of 101 | 1F of 295 | 1F of 379 | 1F of **388** |

The runtime failure set is **byte-identical at the base, at HEAD and at
this window's commit** (`comm` over the sorted `FAIL:`/`ERROR:` lists
returns nothing between `1be3b896` and `d4a23ed8`) — so the agent-text
slices added **no** runtime failure.  `main` differs by exactly the
three `r8` items, because the `r8` test files do not exist there at
all; that is a difference of test inventory, not of outcome.

**One run was NOT a baseline, and the diff said so.**  An intermediate
run at this commit reported **14F + 16E** — four items more than the
base.  All four were
`test_tools_verify_invariants.PrepareCopiesTheWholeComponentsTree`, and
all four failed the same way: `shutil.Error: ... [Errno 122] Disk quota
exceeded` while copying
`components/northstar-agent-runtime/build/lib/` into `/tmp`.  `/tmp` is
a 12G tmpfs that was **80% full**; the bulk of it was not this
window's (wine 1.6G, wasi 815M, wine-stage 1.2G, ghidra.zip 544M).
After removing this window's own detached worktrees the same test file
ran **8 tests, OK** in isolation, and the full suite returned to
14F + 12E with a failure set byte-identical to the base's.

A failure set that grows with the state of the disk is not a baseline,
and the `comm` diff is what separates the two.  Recorded here because
the next window will hit it too.

The 26 items are the same at every point that has the tests:

* **environmental, 13 items** — 2 `test_os_sandbox` (bwrap seccomp probe
  fails: this kernel has no `CONFIG_SECCOMP_FILTER`), 2 `test_sessions`
  (`/tmp/outside.jsonl` permission errors), 7 `test_shell_sessions`
  (`KeyError` from a shared stdout map), 2 `test_tool_input_schema`
  (`jsonschema` errors: the `regex` extra is not installed).
* **host-limitation, 10 items** — 4 `test_cli` doctor checks, 3
  `test_governance_bench` bench checks, `test_plugin_install`,
  `test_scaffold`, `test_sdk`, all of which fail on the same missing
  `CONFIG_SECCOMP_FILTER` (the doctor prints
  `prctl(PR_SET_SECCOMP) reported EINVAL`).
* **pre-existing, 3 items** — `test_r8_commit_attribution` (2) and
  `test_r8_tests_ran_ownership` (1).  These are **not** in `main` at all
  (the `r8` test files do not exist there); they were introduced
  earlier in batch-173 and fail identically at the pre-agent-text base
  `1be3b896`.  They read `~/b173-*.files` manifests, which name slices
  whose commits live on sibling branches (`batch-173-completion-proof`,
  `batch-173-northstar-expand-search-round2`, …), so a tree that does
  not contain those branches reports the slices as unattributed.  See
  §5.

The bench's six failures are named in the report and are the same six
at the base commit `1be3b896` and at HEAD — all live-privilege legs
whose required artefact the host never produced.

---

## 2. The audit's claims, checked against the tree and the runs

### 2.1 Claims that HOLD

| Claim | Where | How it was checked |
|---|---|---|
| Pruning table's before/after sizes | §5 | Every `after` size equals the file's size on disk; every `before` equals `git show 80d8eef6:<path> \| wc -c`. **MATCH.** |
| Pruning total 21883 → 21144, Δ 739 | §5 | Rows sum to 21883 → 21144. **MATCH.** 3.38% ≈ the stated 3.4%. |
| The earlier pointer attempt saved 519 | §5 | At commit `2138fff8` the four files total 21364; 21883 − 21364 = **519**. **MATCH.**  The pointer attempt's own file sizes (2748, 2233) also match. |
| Per-line classification table | §1 | Every row's byte count and all three class columns recomputed from `agent_text_inventory.assertions()`. **7/7 rows MATCH exactly** (e.g. `CLAUDE.md` 0/435/3692; the security-audit skill 76/891/10196). |
| Conditions table | §3 | The table's bytes/tokens recomputed twice: by the guard's own second implementation, and by the harness's own `run_condition.condition_instructions()`. **A-full 5853/1456, B-domain 1226/306, C-minimal 240/60 — MATCH.** |
| The pre-correction catalogue sizes | §3 | The old prompts' actual lengths in `ablation.raw.json` at `bd9930d7`: A-full 5803/1444, B-domain 1176/294. **MATCH.** |
| The text snapshot is byte-identical to `80d8eef6` | §3 | `cmp` of all four files against `git show 80d8eef6:<path>`. **IDENTICAL.** |
| The scorecard's numbers | §4 | Every field of `runs/ablation.json` recomputed from `runs/ablation.raw.json`: 6 runs per arm, median 100.0, mean 100.0, judge medians 94.0, tokens 1456/306/60, the per-test column `2/2, 3/3` ×6. **MATCH on every cell.**  The `never_opened` field was the one exception at the time — see §5.2: the shipped artefact predated the reachability fix.  **Now closed: the re-run's scorecard agrees with the runs on all nine keys, byte-identically — §10.6.** |
| The pre-registered rule | §3 | `ablation.PRUNING_RULE` and `PRUNING_MARGIN` are present in the scratch harness dated **08:43**, before the first worker file (**11:31**). **Pre-registration verified.** |
| "Three skill bodies, eighteen runs, zero opens" | §4 | Across all 18 recorded runs, the union of `opened_files` is `{NORTHSTAR_TASK.json, README.md, archive.py, retry.py, tests/test_contract.py, tests/test_retry.py, .gitignore}` — **no skill file, and `opened_skills` is empty in all 18.** **MATCH** (see §3 for the withdrawal).  **Superseded: the re-run opens a skill in 4 of 18.** |
| The worker timing table | §4 | Reproduced from the worker logs in `/tmp/claude-1001/.../tasks/` via the audit's own `worker_order.py`. w1: 1504/1437/205/253/281/83; w2: 1389/1499/201/78/74; w3: 1563/1079/212/97/103/85. **MATCH.** |
| `.gitignore` opened once in `C-minimal` | §4 | 3 of 18 runs open it, all `C-minimal`; medians 3.5/3.5/4.0. **MATCH.** **Superseded by the re-run: 2 of the 6 `C-minimal` runs (`py-bug-001` r2, `py-sec-001` r3) — see §4.6.** |
| Judge spread 90–97 | §7 | min 90, max 97 across the 18 runs. **MATCH.** |
| Model wrote 0–21 of its own tests | §4 | **SUPERSEDED.** The re-run's `model_tests_written` is min **0**, max **15** — not 21, which was the *pre-fix* run's value. The report's 0–21 was a real drift; see §9.1. |
| The pack has 24 tasks | §4, §7 | `benchmarks/code-tasks/v1/manifest.json` holds **24** tasks, all with a fixture; 22 unused. **MATCH.** |
| The vocabulary's 19/9/16 | §2 | `agent_text_vocabulary.SUBSYSTEMS/BOUNDARIES/ATTACK_CLASSES`: **19/9/16.** **MATCH.** |
| The two missing-module defects | §2 | `approval-binding → approval_chain.py`, `durable-gateway → components/northstar-durable-run/action_gateway.py`; the names the skill's prose gives (`approval_binding.py`, `action_gateway.py` in the runtime) **do not exist**. **MATCH.** |
| The §2 historical claims | §2 | `4716264f` does add `remote_worker` to the interop component's `py-modules`; all four "product modules" the first scratch rule flagged exist. **MATCH.** |
| The diff changes nothing under `components/` | §8 | `git diff --name-only 1be3b896..HEAD -- components/` → **0 files.** **MATCH.** |

### 2.2 The strongest check: every score recomputes from its artefact

The report claims "every score in the scorecard is recomputable from
the artefact the run left behind".  That claim was **executed**, not
read: the harness's own `--rescore` path was run against the recorded
runs in a fresh worktree.

```
rescore py-bug-001-bounded-retry A-full r1: score=100.0 public=1/1 hidden=True
... (18 runs) ...
0 of 18 runs changed score
```

**0 of 18 changed.**  The regenerated `ablation.json` was then compared
field by field against the shipped one.

**The score is reproducible from the patches alone, with no model run.**
That is the claim, and it holds: `conditions`, `verdicts`,
`listed_in_prompt`, `pruning_rule`, `pruning_margin` and `replicates`
all MATCH, and every score in every arm is unchanged.

**But one field did NOT match, and it was the one the withdrawal is
about.**  `never_opened` matched the shipped scorecard (the four listed
files) only *before* the reachability fix; at that point in the
verification it regenerated as **empty**, with a new `unreachable` key
naming those same four files:

| | shipped `runs/ablation.json` | regenerated at that point |
|---|---|---|
| `never_opened` | the four listed files | `[]` |
| `unreachable` | *(key absent)* | the four listed files |

That was the fix working as intended, not a regression:
`scorecard.never_opened` returns only files that were **present** in the
agent's workspace and still unopened, and `scorecard.unreachable`
reports the ones that were never there to open.  The recorded runs
predated the reachability check, so none of them recorded
`reachable_skills`, and `_reachable()` therefore returned the empty
set — which correctly reported all four listed files as never present.

**This is now closed.**  Window 1 re-ran the arms with the fix, and the
committed artefact and the regenerated one now agree — see §5.1.  The
paragraph above is kept because it is the evidence for *why* the two
disagreed, which is the same evidence the withdrawal rests on.

---

## 3. The withdrawal, and whether it is real

Window 1 committed `7c9c9239` and `d4f48109` during this verification:
**the leak-audit finding is withdrawn**, because the installed skills
were untracked and therefore absent from the agent's worktree.

**The mechanism was confirmed against the runtime, not taken on trust.**
`components/northstar-agent-runtime/code_task.py:1341` (in
`IsolatedCodeWorkspace.prepare`) runs

```python
_run_git(repository, "worktree", "add", "--detach", str(worktree), start_commit)
```

A worktree materialises the **commit**, not the working directory.  A
skill installed after the fixture's commit is untracked and does not
exist in the worktree at all.  So "never opened" was true for a reason
that had nothing to do with the model, and the withdrawal is correct.

**The withdrawal was real and the evidence for it existed** — but the
evidence was not in the repository.  The `source_status` /
`repository-snapshot.json` evidence the report quotes was in the
audit's scratch tree and in the workers' run bundles, **not** in
`runs/ablation.raw.json`: the recorded runs carried no reachability
notes.  Two consequences, both now pinned:

* `runs/ablation.json` (the committed scorecard) had **no `unreachable`
  or `reachable_in_prompt` key**, although the shipped `scorecard.py`
  emits both.  It was generated before the reachability fix.  The
  report's §4.1 says "the scorecard reports an unreachable file
  separately from a file the model declined to read" — that was true of
  the *code* and false of the *committed artifact*.  It became true of
  the artifact when the arms were re-run.
* The report's own §4.1 asked for the finding to be withdrawn, and its
  lead (§"Three results worth stating up front"), §4's body and §5
  still asserted the withdrawn finding as established.  **This was an
  internal inconsistency in the report**, and it is the single most
  important thing this verification found.  Window 1 closed it when the
  re-run landed; §5.1 has the measurement.

**The re-run's outcome, measured.**  With the skills genuinely present
in the agent's workspace, the leak audit reads the **opposite** way to
the withdrawn finding: **four of eighteen runs opened a skill, every
one of them on the security task.**  `security-audit` three times,
`northstar-batch` three times, `northstar-verify` never.  The
withdrawn claim was not merely unproven — it was false, and the
withdrawal was the right call.  Section 5.1 has the per-run detail.

---

## 4. Discrepancies found and FIXED

Four defects, all in the report's or the harness's own stated numbers.
Each is fixed, and each fix has a **check that fails on the defect**.

### 4.1 The report stated a percentage the tree does not produce — FIXED

**File:** `docs/design/agent-text-audit.md:170` and `:865`
**Expected:** the report's own classification table sums to 18851
irreducible asserting bytes of 22022, i.e. **85.6%**; the complement of
the checkable share (1676/22022 = 7.6%) is **92.4%**.
**Actual:** the report said **"The other 91% is irreducible"** and
**"the irreducible core section 1 measured at 91% of the tree"**.

91% is neither 85.6% nor 92.4%.  It is the complement of the checkable
share computed as if the structural bytes were irreducible, and it is
the figure the report's own table does not support.

**Fix:** the aggregate sentence now states 92% as *irreducible or
structural*, and gives both numbers the table derives — 18851/22022
(85.6%) asserting irreducible, and the remaining 1495 bytes as
structural text that carries no claim.  The §5 cross-reference now
says **85.6% of the tree's bytes**.

**Check added:** `tests/agent_text_measurements.py`
`classification_total_drift()` — the stated complement must be a number
the table derives (the irreducible share or the complement of the
checkable share), and the stated checkable byte count and percentage
must match the table's sum.  **Verified to fail** on the planted 91%
and on a planted wrong byte count, and to pass on the corrected report.

### 4.2 The inventory table's group token totals were not the sum of its rows — FIXED

**File:** `docs/design/agent-text-audit.md:78`
**Expected:** each row's token count is that file's own bytes ÷ 4
rounded up (`agent_text_inventory.BYTES_PER_TOKEN`, applied per file),
so the group totals must be the **sum of the rows**: always-load
1157 + 59 = **1216**, on-read 686 + 539 + 3091 + 90 + 72 = **4478**.
**Actual:** the report stated **1215** and **4476** — the group *byte*
sums divided by four and rounded up.

The report's total (5694) was already the sum of the rows, so the two
group totals and the total disagreed with each other by two tokens.
This is exactly the defect the report's own §2 "The audit's own
numbers, as a check" section describes — a hand-typed total that does
not equal the sum of the rows above it — in a table that section did
not cover.

**Fix:** the totals are now 1216 and 4478, with a note stating the rule
and showing the arithmetic that produced the old numbers.

**Check added:** `tests/agent_text_measurements.py`
`inventory_table_drift()` — every row's token count must match its own
bytes, and the total and both group totals must equal the sums of the
rows.  **Verified to fail** on the planted 1215/4476 and on a planted
row token count.

### 4.3 The report said "22.7 KB" for 22,761 bytes — FIXED

**File:** `docs/design/agent-text-audit.md:10`
**Actual:** 22761 bytes is **22.23 KiB** or **22.76 kB**; "22.7 KB" is
the decimal reading rounded down, and it disagrees with the report's
own "22.7 KB" reader.  **Fix:** "22.8 KB (22,761 bytes)".  This one is
cosmetic, but it is the same class as the others: a hand-typed copy of
something the tree computes.

### 4.4 The report claimed a fix the code did not have — FIXED

**File:** `research/agent-text-ablation-2026-12/run_condition.py`
**Claim:** §3 of the report and the harness README both say the
evaluator-directory bug was fixed by using **"the pack's own
`run_code_task_pack.EVALUATOR_DIR` constant rather than a literal
string"**.
**Actual:** the shipped harness still carried the **literal**
`".northstar_evaluator"` in two places — `run_condition.py:838`
(`_hidden_suite`) and `run_condition.py:813` (the graded copy's
command rewrite).  The report described a fix that the shipped code did
not contain.

The bug had been fixed in the audit's *scratch* copy (the one that
produced the runs), and the shipped harness was written afterwards with
the literal still in it.  So the report documented the fix but the
repository did not have it — and the repository is what a reader
re-runs.

**Fix:** both sites now read the pack's constant.  `_hidden_suite`
copies to `checkout / run_code_task_pack.EVALUATOR_DIR`, and the graded
copy rewrites the path the *pack* names
(`pack_suite_path = "%s/test_hidden.py" % run_code_task_pack.EVALUATOR_DIR`)
rather than a literal of its own.

**Verified behaviour-preserving:** the `--rescore` path was re-run over
all 18 recorded runs after the change — **0 of 18 runs changed score**.

**Check added:** `tests/test_agent_text_ablation_reachability.py`
`EvaluatorDirectoryTests` — the harness must not spell the pack's
evaluator directory itself; the pack's constant and the suite commands'
own paths must agree; and the graded rewrite must name the pack's path.
**Verified to fail** when the literal is planted back.

### 4.5 The harness defined the same function twice — FIXED

**File:** `research/agent-text-ablation-2026-12/drive_ablation.py`
**Actual:** the file carried **two identical definitions** of
`_rescore` — at line **258** and again at line **306** — with the
`if __name__ == "__main__":` guard wedged **between** them (line 302).

The two copies were byte-identical, so nothing measured was wrong.  But
the guard's position meant the module had **two different bindings**:

* run as a script (`python3 drive_ablation.py --rescore`), the
  `SystemExit` at line 303 fires **before** line 306 is reached, so the
  script binds the **first** copy;
* imported as a module, the second definition overwrites the first, so
  the module binds the **second** copy.

The next edit to either copy would have made the two disagree silently —
the script path and the library path scoring the same runs differently,
with nothing in the tree to say so.

**Fix:** the second copy is removed and the `__main__` guard is now the
last thing in the file, so there is one definition and one binding.

**Verified behaviour-preserving:** the `--rescore` path was re-run over
all 18 recorded runs after the change — **0 of 18 runs changed score**,
and the regenerated scorecard is unchanged from the pre-fix rescore
byte for byte.

**Check added:** `tests/agent_text_measurements.py`
`harness_duplicate_definitions()` — parses every module in the harness
and reports any top-level name defined more than once.  Wired into
`all_problems()`, so it runs in CI with the other agent-text checks.
**Verified to fail** on the pre-fix file: restoring the defective
`drive_ablation.py` makes the check print

```
agent-text-measurements: the harness module drive_ablation.py defines
_rescore 2 times; the copy that runs depends on where in the file it
sits, so the module is not the thing it appears to be
```

and exit 1; with the fix it prints `OK`.

### 4.6 The re-run's prose stated the wrong `.gitignore` count — FIXED

**File:** `docs/design/agent-text-audit.md`, §4
**Claim:** "The `C-minimal` arm opened `.gitignore` once, in one run."
**Actual:** the re-run's recorded runs open it in **two**: `C-minimal` /
`py-bug-001-bounded-retry` r2 and `C-minimal` / `py-sec-001-archive-path`
r3.  (The pre-fix runs opened it in three, so the count did change — but
it changed to two, not to one.)

**Fix:** the sentence now says "in **two** of its six runs" and names
both runs, so the claim can no longer be wrong without being
checkable.

**Check added:** `tests/agent_text_measurements.py`
`gitignore_count_drift()` and `leak_audit_drift()` — the leak-audit
table's per-skill open counts and §4's `.gitignore` count are both
recomputed from the raw file's own `opened_skills` and `opened_files`
notes.  Wired into `all_problems()`, so they run in CI.
**Verified to fail** on the planted defect: the count read "one" makes
the check print "the report says the C-minimal arm opened .gitignore in
1 runs, but the recorded runs open it in 2".

`leak_audit_drift()` is the broader check: the leak audit is the
audit's only DISCRIMINATING measurement — the score saturated at 100.0
in all eighteen runs — so after the harness fix its open counts are
claims about the MODEL, and every one of them is now recomputable from
the runs.  The pre-fix table ("0/18 for all three skills") would have
been caught by the same check.

---

## 5. Reported, and what Window 1 did about it

### 5.1 and 5.2 The re-run CLOSED both — verified, not assumed

Both items above were reported to Window 1 with the evidence attached.
Window 1 then **re-ran the arms with the fix** and rewrote the audit's
lead, §4, §4.1 and §5.  This verification **re-measured the re-run**
rather than taking the new prose on trust.

**The re-run's raw outcomes** (`runs/ablation.raw.json`, 18 runs):

| | value |
|---|---|
| runs recording `reachable_skills` | **18 of 18** — the six `C-minimal` runs record an empty list, because that arm installs nothing |
| runs recording `unreachable_skills` | **18 of 18** (all empty) |
| scores | 18/18 at 100.0 — the saturation finding reproduced exactly |
| runs that opened a skill | **4**, all on `py-sec-001-archive-path` |
| `northstar-batch` opens | **3/18**, all on `py-sec-001` |
| `security-audit` opens | **3/18**, all on `py-sec-001` |
| `northstar-verify` opens | **0/18** |

The per-skill counts, the run-by-run table in the audit's §4, and the
"four of eighteen runs, every one on the security task" claim were
each recomputed from the raw file and **match exactly**.

**The leak audit now reads the opposite way to the withdrawn finding**,
which is the point of the withdrawal having been taken seriously: with
the skills genuinely present, the model reached for `security-audit` on
the security task and never reached for `northstar-verify` — and never
reached for anything on the bug-fix task.  The catalogue is load-bearing
on exactly the task it was written for.

**The scorecard's `unreachable` is empty** and `never_opened` is
`['.northstar/skills/northstar-verify/SKILL.md', 'CLAUDE.md']` — the
two files that were present and still unread.  This closes §5.2: the
committed artefact now carries the `unreachable` and `reachable_in_prompt`
keys the shipped `scorecard.py` emits, and the re-run's reading and the
committed artefact's reading agree.

**One number in the new prose was wrong, and was fixed here.**  The
rewritten §4 says the `C-minimal` arm "opened `.gitignore` once, in one
run".  The re-run's data shows **two**: `py-bug-001-bounded-retry` r2
and `py-sec-001-archive-path` r3.  (The pre-fix runs had three, so the
count did change — but it changed to two, not to one.)  Corrected in
`docs/design/agent-text-audit.md` with the two runs named, so the
sentence can no longer be wrong without being checkable.

Everything else in the rewritten sections was verified against the
artefacts and stands.

### 5.3 The three `r8` attribution failures are outside this slice's scope

`test_r8_commit_attribution` (2) and `test_r8_tests_ran_ownership` (1)
fail identically at the pre-agent-text base `1be3b896`, so they are not
this slice's regression.  Their cause is structural: the tests read
`~/b173-*.files` manifests for **113** slices, and ten of those slices'
commits live on sibling branches (`batch-173-completion-proof`,
`batch-173-northstar-expand-search-round2`,
`batch-173-compaction-loss-bench`, …) that this branch does not
contain.  A tree without those branches reports their manifest files as
"never committed".  These tests are **absent from `main` entirely** (the
`r8` test files do not exist there), so this is not a regression
against the base either.

Fixing them is a branch-topology question — merging the sibling slice
branches, or teaching the test to resolve a slice's commits across
branches — and it is **not** the agent-text slice's work.  Reported
here.

### 5.4 The bench differs between `main` and this branch

`main` (`2db42e93`) benches at `denial 26/26, metrics 121/121`; this
branch benches at `denial 24/26, metrics 118/121`.  The report's claim
is against **its own base commit `1be3b896`**, and there the bench is
**identical** to HEAD (`denial 24/26, metrics 118/121`, the same six
named failures).  So the report's comparison is correct and the
difference is inherited from the branch's base, not introduced by the
agent-text work.  Noted because a reader comparing against `main`
would see a difference the report does not mention.

---

## 6. Verification method

* **Every suite was run twice** — once at HEAD and once in a detached
  worktree at the base commit — so a failure could be attributed to the
  change rather than to the environment.
* **Every number in the report was recomputed from the tree or the
  recorded runs**, not read from the report.  The scorecard was
  recomputed from `ablation.raw.json` field by field; the classification
  table was recomputed by re-running the classifier; the conditions
  table was recomputed by running the harness's own builder.
* **Every check added here was shown able to fail**: the defect was
  planted in a throwaway worktree and the guard was shown to catch it,
  then the tree was restored and the guard shown to pass.  A check that
  has only ever passed is not a check.
* **No live worktree was mutated.**  All probing was done in detached
  worktrees under `/tmp` and the scratch tree; the shared tree was
  never `git checkout`-ed, never stashed, and never had a mutant
  applied to it.
* **No new slice was implemented.**  The six fixes above are corrections
  to stated numbers, to a claim about code that did not match the code,
  and to a duplicated definition in the instrument.

## 7. Bottom line

The agent-text work's **measurements are sound**.  Every score in the
scorecard recomputes from its artefact, the classification table
recomputes from the classifier, the conditions table recomputes from the
harness, the snapshot is byte-identical to the commit it names, the
pre-registration predates the runs, and the runtime failure set is
identical at the base commit, at HEAD and at this window's commit.

**Six discrepancies were found and fixed** (§4): three hand-typed
numbers in the report that the tree does not produce, one report claim
that described a fix the shipped code did not contain, one duplicated
definition in the harness that gave the module two bindings, and one
count in the re-run's prose that the runs do not produce.  Each fix
now has a check that fails on the defect.

**Two things were reported for Window 1, and Window 1 closed both**
(§5.1): the report's §4 and §5 contradicted the lead's withdrawal, and
the committed scorecard predated the reachability fix.  The arms were
re-run with the fix, the report's lead/§4/§4.1/§5 were rewritten, and
this verification re-measured the re-run: all 18 runs now carry the
reachability notes, 12 of them non-empty (the six `C-minimal` runs
record an empty list, because that arm installs nothing), `unreachable`
is empty, 4 runs opened a skill and all 4 were on the security task,
and the saturation reproduced exactly (18/18 at 100.0).  One number in
the rewritten prose was wrong and was fixed here (the `.gitignore`
count: two runs, not one).

**Still open, and not this slice's work** (§5.3): the three `r8`
attribution failures, which read sibling branches' manifests and fail
identically at the base commit.

**Final suite state on the tree as it stands:** repository `tests/`
**401** tests, 1 fail (the pre-existing `test_code_task_pack` fixture
failure, identical at `main`, at the base and here); runtime component
21531 tests, the same 26 baseline failures as the base commit; the seven
other components (53 + 57 + 54 + 94 + 37 + 231 + 67) all **OK**;
TypeScript face 60/60; bench `budget 3/3, denial 24/26, injection 11/11,
metrics 118/121, redteam 7/8`, identical to the base commit; docbuild
**OK** (8 components, 1167 modules, 220 markdown files — contaminated †).  The agent-text
checks — vocabulary, rules, measurements — all **OK**.

---

## 8. Re-confirmation, 2026-12-10 08:53

The verification was asked to check for anything new since
`87b490d9`.  **Nothing has landed**: `git log 87b490d9..HEAD` is empty,
the working tree carries no modified tracked file, the only untracked
paths are `.poteto-scratch/` and `docs/agent-os-process-model.md` (a
design proposal that is not part of this slice), and no branch ref has
moved since 07:41.

So the previous verification stands, and it was **re-measured rather
than asserted**:

| Suite | Re-measured | Same as §1? |
|---|---|---|
| Repository `tests/` | **401 tests, 400 pass, 1 fail** | yes — the same `test_code_task_pack` failure |
| Runtime component | **21531 tests, 14F + 12E**, failure set **byte-identical** to base `1be3b896` | yes |
| Seven other components | 53 + 57 + 54 + 94 + 37 + 231 + 67, all **OK** | yes |
| TypeScript face | 60/60 | yes |
| Governance bench | `budget 3/3, denial 24/26, injection 11/11, metrics 118/121, redteam 7/8` | yes |
| Doc build | **OK** — 8 components, 1167 modules, 220 markdown files — contaminated † | yes |
| agent-text guards | 22 + 35 + 12 + 10 + 27 = **106 tests, all OK** | yes |
| agent-text CI checks | vocabulary / rules / measurements, all **OK** | yes |

The recorded-run claims were re-derived from
`runs/ablation.raw.json` and are unchanged: 18 runs, all scoring 100.0;
the scorecard's nine keys with `never_opened` naming
`northstar-verify` and `CLAUDE.md` and `unreachable` empty;
`security-audit` opened 3/18 and `northstar-batch` 3/18, all on
`py-sec-001-archive-path`; 4 runs opening a skill; `.gitignore` opened in
2 of the 6 `C-minimal` runs; the reachability key present in all 18
runs and non-empty in 12.

The harness's own `--rescore` path was run again over all eighteen
recorded runs: **0 of 18 changed score**, and the regenerated scorecard
is **byte-identical** to the committed one.  The scorecard is still
reproducible from the patches alone.

**No discrepancies were found in this pass, and none were fixed** —
because none were there.  A verification that reports a discrepancy on
a tree it has already verified would be manufacturing work.

---

## 9. Re-verification of the finer-metric slice, 2026-12-10

This slice carried the finer metric — the count of the model's own
tests — from the harness into the report, and found that the check
guarding it **was itself broken**.  Both are re-measured here.

### 9.1 The drift the check missed was real

The report stated that the model wrote **0 to 21** of its own tests.
The recorded runs say **0 to 15**.  The number was the pre-fix run's,
carried over when the re-run replaced the runs.

The check that should have caught it did not, for two independent
reasons, and both are pinned by tests:

| Defect | Effect | Control |
|---|---|---|
| The claim's regex required the phrase on **one line**; the report wraps its prose at ~78 columns, so the phrase spans a newline | The pattern never matched, so the check reported nothing | Reconstructing the pre-fix regex alone reproduces `[]` on the real tree — see §9.3 |
| The section lookup stripped only `4.`-shaped numbers, so it could not find a `###` subsection numbered `4.2` | The check could not locate its own table | `SectionLookupTests` |

The fix makes the check's **absence** an error rather than a pass: a
report that states no range is now a problem, and the finer metric's
per-condition table is checked against the runs like every other number
in the report.  `FinerMetricDriftTests` — 9 tests — covers the wrapped
claim, the one-line claim, an absent claim, a wrong median, a wrong
range, a missing row, a wrong run count, a missing table, and runs
that carry no metric at all.

### 9.2 The finer metric, re-derived from the runs

Recomputed from `runs/ablation.raw.json`, not read from the report:

| Condition | Runs | `model_tests_written` | Median | Range |
|---|---|---|---|---|
| `A-full` | 6 | 4, 5, 3, 14, 10, 11 | 7.5 | 3-14 |
| `B-domain` | 6 | 6, 3, 6, 13, 14, 8 | 7.0 | 3-14 |
| `C-minimal` | 6 | 0, 4, 4, 15, 10, 0 | 4.0 | 0-15 |

**MATCH** with the report's scorecard table and with §4.2.

Two further claims were checked against the runs rather than read:

* **Every model's own test passed.**  `own_tests_passed` equals
  `own_tests_total` in all 18 runs.  So the metric counts self-testing
  volume, not correctness — and the report now says so.
* **The metric is reproducible from the patches alone.**  The count of
  `def test_*` lines *added* by each run's patch equals the recorded
  `model_tests_written` in **18 of 18** runs — an independent check that
  does not go through the harness's own counter.

**The significance claim was recomputed, not asserted.**  A
Mann–Whitney test on the recorded counts gives `A-full` vs `C-minimal`
z = 0.88, p = 0.38; `B-domain` vs `C-minimal` p = 0.34; `A-full` vs
`B-domain` p = 0.75.  **MATCH** with the report's stated values.  The
report's reading — that the direction is suggestive but not
significant — is the correct one for these numbers.

### 9.3 The non-vacuity control, executed

The pre-fix check was reconstructed from the fixed one (its regex
restored to the single-line form, its section lookup restored to the
`4.`-only form) in a throwaway module, and pointed at the real tree:

```
DEFECT A (single-line regex) on the real tree: []          <- SILENT
DEFECT A, stale wrapped claim:                     []          <- SILENT
DEFECT B (old number-stripper): two-digit subsection found? False
```

Both defects are silent, and both are now pinned.  A check whose
failure mode is silence is the audit's recurring failure mode, caught
for the third time in its own instrument.

### 9.4 Suite state

| Suite | Result |
|---|---|
| Repository `tests/` | **460 tests, 459 pass, 1 fail** — the same pre-existing `test_code_task_pack` fixture failure, which fails identically at the base commit `1be3b896` |
| agent-text guards | 22 + 35 + 12 + 10 + 81 = **160 tests, all OK** |
| `tests/test_agent_text_measurements.py` | OK — 81 tests (was 27) |

The baseline before this slice was **408 pass, 1 fail**; the slice
adds 29 passing tests and no new failures.

**No component code was touched.**  `git diff --name-only 1be3b896..HEAD
-- components/` remains empty.

### 9.5 The silent-pass sweep, and its control

Every check in `tests/agent_text_measurements.py` was pointed at a
report whose section headings had been renamed, so that the check
could not find what it was checking.  **Ten of the eleven went
quiet** — they reported no problems, which is exactly what a passing
check reports.

| Check | Before | After |
|---|---|---|
| `leak_audit_drift` | silent | complains |
| `scorecard_drift` | silent | complains |
| `saturation_drift` | silent | complains |
| `finer_metric_drift` | silent | complains |
| `condition_drift` | silent | complains |
| `classification_total_drift` | silent | complains |
| `classification_drift` | already loud | complains |
| `inventory_table_drift` | silent | complains |
| `gitignore_count_drift` | silent | complains |
| `pruning_drift` | silent | complains |
| `total_drift` | silent | complains |

**The control.**  The pre-fix module was reconstructed from the fixed
one — its silent returns restored — and pointed at the same renamed
report: **10 of 11 went quiet**, reproducing the defect exactly.

The fix is structural, not per-check: one helper (`_require_section`)
turns every missing section into a complaint, every empty-table case
into an error, and every claim the report is supposed to make into a
*mandatory* one.  `SilentPassTests` makes it permanent.

**Suites after the sweep.**  Repository `tests/`: **426 tests, 425
pass, 1 fail** — the same pre-existing `test_code_task_pack` failure.
Agent-text guards: **160 tests, all OK**.

---

## 10. Re-verification of the silent-pass sweep and the overlap claim, 2026-12-10

Four commits landed since §9: `d67abddc` (the silent-pass sweep),
`ff0ee88f` (the arms' overlap claim), and `8648f427` (the suite
counts).  All three are re-measured here.

### 10.1 The sweep's claim, reproduced independently

`d67abddc` says ten of the eleven checks "were checking nothing" —
that each was pointed at a report whose section heading had been
renamed, found nothing, and reported no problems.

**The probe was re-run here from scratch**, not taken from the
commit: a copy of the report was made with every heading in
`SECTIONS_A_CHECK_READS` renamed, and each check was asked what it
said.

| Check | Renamed section | Real tree |
|---|---|---|
| `leak_audit_drift` | complains | quiet |
| `scorecard_drift` | complains | quiet |
| `saturation_drift` | complains | quiet |
| `finer_metric_drift` | complains | quiet |
| `condition_drift` | complains | quiet |
| `classification_total_drift` | complains | quiet |
| `classification_drift` | complains | quiet |
| `inventory_table_drift` | complains | quiet |
| `gitignore_count_drift` | complains | quiet |
| `pruning_drift` | complains | quiet |
| `total_drift` | complains | quiet |

**11 of 11 complain; 11 of 11 are quiet on the real tree.**  The claim
holds.

### 10.2 But a renamed section is the WEAKEST form of the defect

A check that complains when its section is gone is necessary, not
sufficient.  The question that matters is whether each check catches a
**number that is wrong**.  Every check was therefore given a planted
numeric drift — the report edited, the runs untouched — and the
failure message read.

| Check | Planted drift | Caught? |
|---|---|---|
| `scorecard_drift` | `A-full` median 100.0 → 90.0 | yes — "the scorecard says A-full has median 90.0; the runs give 100.0" |
| `scorecard_drift` | `A-full` runs 6 → 7 | yes |
| `saturation_drift` | spread "zero" → "seven" | yes — the claim no longer parses, and the check says so |
| `finer_metric_drift` | range 0–15 → 0–21 | yes — "the recorded runs wrote 0 to 15" |
| `finer_metric_drift` | `A-full` median 7.5 → 8.5 | yes |
| `finer_metric_drift` | `A-full` range 3–14 → 3–15 | yes |
| `leak_audit_drift` | `northstar-batch` opened 3/18 → 5/18 | yes |
| `pruning_drift` | `CLAUDE.md` after 4487 → 9999 | yes — "the tree says 4487" |
| `total_drift` | pruning total 21144 → 20000 | yes — "the rows sum to 21883->21144" |
| `classification_drift` | `CLAUDE.md` irreducible 3692 → 3000 | yes |
| `classification_total_drift` | total 22022 → 22023 | yes |
| `classification_total_drift` | share 7.6% → 7.7% | yes |
| `inventory_table_drift` | `CLAUDE.md` bytes 4625 → 4626 | yes |
| `condition_drift` | `A-full` bytes 5853 → 5854 | yes — "the text is 5853" |
| `condition_drift` | `C-minimal` tokens 60 → 61 | yes — "the text is 60" |
| `gitignore_count_drift` | two runs → three runs | yes — "the recorded runs open it in 2" |

**15 of 15 numeric drifts are caught.**  No check is merely a
presence check in disguise.

### 10.3 The overlap claim, and its guard

`ff0ee88f` says §4.2's "the maximum of `C-minimal` (15) is above
every catalogue run **but one**" was wrong, and that the runs say
**every**.

Measured from `runs/ablation.raw.json`:

```
catalogue arms, pooled   3 3 4 5 6 6 8 10 11 13 14 14
C-minimal                0 0 4 4 10 15
```

`C-minimal`'s maximum is 15, and every one of the twelve catalogue
runs is below 15 — so **12 of 12**, and "but one" understated the
overlap.  **The defect was real.**  The report now says "above
**every** catalogue run" and adds that the two distributions overlap
and that the ranges do not separate the arms.

The new guard `_finer_metric_overlap_drift` was given three planted
claims and catches all three:

| Planted | Caught? |
|---|---|
| "above every catalogue run but one" | yes — "it is above 12 of 12" |
| "above every catalogue run but two" | yes |
| `C-minimal`'s maximum stated as 14 | yes — "the runs say 15" |

### 10.4 The significance figures, recomputed a third time

§9.2 recomputed them once; they are recomputed here from scratch, by
a two-sided Mann–Whitney U with the tie correction, over the recorded
counts.

| Contrast | Window 1's figure | Recomputed here |
|---|---|---|
| `A-full` vs `C-minimal` | z = 0.88, **p = 0.38** | z = 0.89, **p = 0.373** |
| `B-domain` vs `C-minimal` | p = 0.34 | **p = 0.334** |
| `A-full` vs `B-domain` | p = 0.75 | **p = 0.747** |

**MATCH.**  The report's reading — suggestive direction, not a
significant result — is the correct one for these numbers, and the
report says so in those words.

### 10.5 The other §4.2 claims, re-derived

| Claim | Measured | Match? |
|---|---|---|
| "both of the `C-minimal` runs that wrote no tests at all are in that arm, while neither catalogue arm contains one" | `C-minimal` has two 0s; the twelve catalogue runs are 3,3,4,5,6,6,8,10,11,13,14,14 — no 0 | yes |
| "the minimum of the catalogue arms (3) is above the minimum of `C-minimal` (0)" | 3 > 0 | yes |
| "In all eighteen runs the model's own tests **all passed**" | `own_tests_passed == own_tests_total` in **18 of 18** | yes |
| "the medians are 7.0 and 4.0" | catalogue pooled median 7.0; `C-minimal` median 4.0 | yes |
| "every arm's blind-judge median was **94.0**" | `A-full` 94.0, `B-domain` 94.0, `C-minimal` 94.0 | yes |

### 10.6 The scorecard is still reproducible from the patches

The harness's own `--rescore` path was run again at `8648f427`, in a
fresh detached worktree, over all eighteen recorded runs:

```
rescore py-bug-001-bounded-retry A-full r1: score=100.0 public=1/1 hidden=True
... (18 runs) ...
0 of 18 runs changed score
```

**0 of 18 changed.**  The regenerated scorecard was then compared with
the committed one **key by key**:

| Key | Match |
|---|---|
| `conditions` | yes |
| `listed_in_prompt` | yes |
| `never_opened` | yes |
| `pruning_margin` | yes |
| `pruning_rule` | yes |
| `reachable_in_prompt` | yes |
| `replicates` | yes |
| `unreachable` | yes |
| `verdicts` | yes |

**9 of 9 match, and the two are byte-identical** (sorted keys).  This
is stronger than §2.2's measurement, which found six of seven common
keys matching: `never_opened` was the one exception there, and the
re-run's scorecard now agrees with the runs on all nine.

`fill_scorecard.py`, which regenerates the report's scorecard *table*
from the runs, reports **`changed: False`** — the table in
`docs/design/agent-text-audit.md` is exactly what the recorded runs
produce, and no hand-editing has crept in.

### 10.7 Suites at `8648f427`

Every suite was run at the settled HEAD.

| Suite | Result | Window 1's claim |
|---|---|---|
| Repository `tests/` | **460 tests, 459 pass, 1 fail** | 460 / 459 / 1 — **match** |
| agent-text guards | 22 + 35 + 12 + 10 + 81 = **160, all OK** | 160 — **match** |
| `tests/agent_text_vocabulary.py` | OK — 19 subsystems, 9 boundaries, 16 attack classes | match |
| `tests/agent_text_rules.py` | OK | match |
| `tests/agent_text_measurements.py` | OK | match |
| Governance bench | `budget 3/3, denial 24/26, injection 11/11, metrics 118/121, redteam 7/8` | match |
| Doc build | **OK** — 8 components, 1167 modules, 215 markdown files † | match |
| Runtime component | 21531 tests, **14F + 12E** — the failure set measured at the base commit `1be3b896` in a detached worktree and unchanged; `components/` is byte-identical since the last measurement (`git diff --stat 2aa4e97c HEAD -- components/` is empty) | match |

The single repository failure is the pre-existing
`test_code_task_pack` fixture failure, which fails identically at the
base commit.

### 10.8 What this pass found

**One discrepancy in my own report, fixed:** §2.1's row "Model wrote
0–21 of its own tests" was a *stale* claim of the kind this report
exists to catch — it still asserted 21 after §9.1 had measured 15.
That row now records the supersession, and the `.gitignore` row above
it (which still read "3 of 18 runs open it, all `C-minimal`") is
marked superseded too.

**No discrepancy in Window 1's new work.**  Every claim in `d67abddc`,
`ff0ee88f` and `8648f427` was reproduced from the tree or the runs:
the eleven silent checks, the overlap claim, the significance figures,
the median and own-test claims, and the suite counts.

**The one thing the audit does not check** is worth stating plainly:
the scorecard's *blind-judge* and *instruction-token* columns are
read by no guard.  Both were verified here against the runs (judge
medians 94.0/94.0/94.0, tokens 1456/306/60 — all matching), but a
future drift in either would go uncaught.  That is a gap in the
instrument, not a discrepancy in the report, and it is reported here
rather than fixed, because fixing it is a new slice and this window
does not build slices.

---

## 11. A third pass, on Window 1's suite-count and snapshot guards

Two more guards arrived while this pass was running: `suite_count_drift`
(the results table's per-suite test counts) and `snapshot_path_drift`
(the report must name the snapshot the harness actually reads).  Both
were measured here, and **one real defect was found in the report** and
fixed by Window 1; **one transient defect was found in the new guard
itself** and fixed before it was committed.

### 11.1 The report pointed at a snapshot that is not in the delivery

The audit said the conditions are built from a snapshot at
**`.poteto-scratch/textsets/`**.  That path is the audit's own
untracked scratch tree; the **shipped** harness reads
`research/agent-text-ablation-2026-12/textsets/`:

```
run_condition.py:62:  _TEXTSETS = Path(__file__).resolve().parent / "textsets"
```

So the report was describing a snapshot that no longer exists in the
delivery — the reader following the path would find nothing, and a
reader looking for the text the experiment actually measured would not
find it where the report says it is.

The corrected path was verified file by file against the commit the
report names as the snapshot's source (`80d8eef6`):

```
IDENTICAL  .claude/skills/northstar-batch/SKILL.md
IDENTICAL  .claude/skills/northstar-verify/SKILL.md
IDENTICAL  CLAUDE.md
IDENTICAL  skills/security-audit/SKILL.md
```

**All four files are byte-identical to `80d8eef6`**, so the report's
"the snapshot is byte-identical to `80d8eef6`" claim is now true of
the snapshot the harness actually reads, and the byte counts the
report quotes (4625, 12364, 2741, 2153) are the sizes of that
snapshot.  **FIXED** — the report now names the shipped path.

The new guard `snapshot_path_drift` reads the path out of the harness's
own source rather than hard-coding it, so it cannot drift from the
thing it checks.  Its non-vacuity was exercised: putting
`.poteto-scratch/textsets/` back into the report produces *"the report
says the conditions are built from .poteto-scratch/textsets; the
harness reads research/agent-text-ablation-2026-12/textsets"*.

### 11.2 The runtime test count: 21531 is right, and it took work to say so

The report says the runtime component suite has **21531** tests.  The
first version of `suite_count_drift` disagreed — it reported **21595**
and would have failed the report on a number that is correct.

The discrepancy is not a rounding error, and the resolution is that
**"how many tests does this suite have" has no single answer** — it
depends on the runner:

| Measure | Count |
|---|---|
| `unittest discover` (the command the report names) | **21531** |
| `pytest --collect-only` (the command CI runs) | **31655** |
| AST: methods in **any** class, `test`-prefixed | 21593 |
| AST: methods in `TestCase` subclasses only | 21021 |
| AST: module-scope `test`-prefixed functions | 9815 |

`unittest`'s own loader was asked directly:

```python
loader = unittest.TestLoader()
suite = loader.discover('tests', pattern='test_*.py')
# -> 21531
```

**21531 is exactly what the report states**, and it is exactly what the
command the report names (`python3 -m unittest discover -s tests`)
reports.  The AST count of 21593 is *higher* because it counts methods
in classes that `unittest` does not collect: 572 of them live in
classes that do not derive from `TestCase`, of which 330 are in
module-level classes named `Test*` — classes `pytest` collects and
`unittest` skips.  Four files (`test_blind_rerunner.py`,
`test_benchmark_runner_spec.py`, `test_tenant_quotas.py`,
`test_coverage_manifest.py`) are pytest-style throughout, which is why
CI's `pytest -q tests` collects 31655 and `unittest` collects 21531.

The guard's first version counted *every* class, so it was wrong by 64
and would have failed a correct report.  The version that landed
**skips directories** — a component suite's count is *measured*, not
derived, because the count depends on the runner — and checks only the
repository's own test FILES, where "the number of `test` methods in the
file" is well defined.  Its non-vacuity was exercised on three planted
defects:

| Planted | Result |
|---|---|
| `tests/test_agent_text_ablation_reachability.py` 35 → 36 tests | caught — "the file has 35" |
| a row naming a suite that is not in the tree | caught |
| the check script `tests/agent_text_measurements.py` counted as a test file | caught |

### 11.3 A transient defect in the new guard, fixed before it landed

The first version of `suite_count_drift` **defined `_count_test_methods`
twice**, at lines 1335 and 1354, with byte-identical bodies.  The
second definition shadows the first.

This is worth naming precisely because it is the *same defect class* as
the one this batch already fixed in the harness (§4.5: `drive_ablation.py`
defined `_rescore` twice, the second copy below the `__main__` guard, so
the script path and the import path bound different functions) — and
because the guard suite that exists to catch it,
`harness_duplicate_definitions`, **only looks under
`research/agent-text-ablation-2026-12/`**:

```python
harness = root / "research/agent-text-ablation-2026-12"
for path in sorted(harness.glob("*.py")):
```

so it cannot see a duplicate in the guard module itself.  The duplicate
was removed before the work was committed; the version at HEAD has one
`_count_test_methods` and no duplicate top-level names.

**This is a gap in the instrument, not a discrepancy in the report**, and
it is reported here rather than fixed — a duplicate check in the guard
module is a new slice, and this window does not build slices.

### 11.4 The two stale rows in the results table, fixed

The table's row for `tests/agent_text_measurements.py` read **"OK — 52
tests"**, which was two errors in one cell: 52 was not the count, and
`agent_text_measurements.py` is the **check script**, not a test file —
it has no `test_` methods at all.  The table now carries the check
script's own row with no count, and one row per test file:

| Suite | Stated | Measured |
|---|---|---|
| `tests/test_agent_text_measurements.py` | 63 | 63 |
| `tests/test_agent_text_ablation_reachability.py` | 35 | 35 |
| `tests/test_agent_text_inventory.py` | 22 | 22 |
| `tests/test_agent_text_rules.py` | 12 | 12 |
| `tests/test_agent_text_vocabulary.py` | 10 | 10 |

All five were re-measured here by running each suite.

### 11.5 The diff-scope claim, re-checked

The report says the branch's diff is "the whole diff is `CLAUDE.md`,
three skill files, the report, the audit's own tests, and the ablation
harness under `research/`".  Measured:

```
$ git diff --name-only 1be3b896 HEAD | sed 's|/[^/]*$||' | sort -u
.claude/skills/northstar-batch
.claude/skills/northstar-verify
.github/workflows
CLAUDE.md
docs/design
research/agent-text-ablation-2026-12
skills/security-audit
tests
```

`components/` is absent, which is the claim that matters and is
checked by `component_diff_drift`.  But the enumeration is **incomplete
on one count**: `.github/workflows` is in the diff and is not in the
report's list.  It is a CI change, not a component change, so the
report's *argument* is unaffected — but the list says "the whole diff
is" and it is not.  **Reported here; not fixed**, because editing the
audit's prose while Window 1 is mid-commit on the same file risks a
conflict, and the claim is not false in substance (no `components/`
change).

### 11.6 Suite state at this pass

| Suite | Result |
|---|---|
| Repository `tests/` | **460 tests, 459 pass, 1 fail** — the same pre-existing `test_code_task_pack` fixture failure (the count rose from 430 because the new guards carry seven tests, and this window's wiring test one more) |
| agent-text guards | 22 + 35 + 12 + 10 + 81 = **160, all OK** |
| `tests/agent_text_measurements.py` | OK |
| Governance bench | `budget 3/3, denial 24/26, injection 11/11, metrics 118/121, redteam 7/8` |
| Doc build | **OK** — 8 components, 1167 modules, 215 markdown files † |
| Runtime component | 21531 tests, 14F + 12E — the failure set measured at the base commit `1be3b896` in a detached worktree and unchanged; `components/` is byte-identical since the last measurement |

† **The doc-build markdown count was wrong in every earlier revision of
this report, and is corrected here to 215.**  The figure 220 (and later
222) was measured in the SHARED working tree, which contains
`.pytest_cache/` directories and three untracked `docs/` files that are
not in the repository.  `tests/docbuild.py` excludes `.poteto-scratch`,
`node_modules` and `.git`, but not `.pytest_cache`, so the four
`.pytest_cache/README.md` files pytest generates were counted as
documentation.  Measured in a clean worktree at `5c30216f`:

```
$ python3 tests/docbuild.py verify
api pages: 8 components, modules 1167
markdown files checked: 215
```

and independently, from git's own index — 732 tracked `.md` files, of
which 215 survive the exclusion of `research/` and the excluded
directory names, at every commit from `8eb1a8a8` to `5c30216f`.  The
**component and module counts (8 and 1167) were always right**; only the
markdown count was contaminated.  The lesson is the one this batch keeps
relearning: a number measured in the tree where the work happens is not
a measurement of the commit.

### 11.7 A NEW GUARD THAT CI NEVER CALLS

`b796c51d` added `snapshot_path_drift`, and it works: planting the
stale `.poteto-scratch/textsets/` path in the report produces

> the report says the conditions are built from .poteto-scratch/textsets;
> the harness reads research/agent-text-ablation-2026-12/textsets

**But `all_problems` does not call it.**  `all_problems` is what
`tests/agent_text_measurements.py` runs, and CI runs that script
(`.github/workflows/test.yml:301`).  So the drift is detected by a
function nothing calls, and the CI entry point stays quiet.

Measured, on a probe tree with every file the report names:

```
BASELINE all_problems:            [2 unrelated probe-tree complaints]
PLANTED (report names the scratch path):
  snapshot_path_drift alone:       ["the report says ... the harness reads ..."]
  all_problems (the CI entry point): [the SAME 2 unrelated complaints]
```

**The planted drift does not reach the CI entry point.**  This is the
*same* failure mode the batch has been fixing in this instrument since
§4.5 — **a check whose failure mode is silence** — and it is the
third instance of it in one module.

The module's two lists have drifted apart.  Measured against the
source:

| | count |
|---|---|
| checks in the silent-pass sweep (`SilentPassTests.CHECKS`) | 13 |
| checks wired into `all_problems` | 14 |
| **in the sweep but NOT wired** | **`snapshot_path_drift`** |
| wired but not in the sweep | `component_diff_drift`, `harness_duplicate_definitions` |

`snapshot_path_drift` is in the *test* list and not in the *production*
list, so `SilentPassTests` proves it works and CI never runs it.  The
two checks that are wired but not in the sweep are not silent for the
same reason — `component_diff_drift` returns `[]` when its claim is
removed from the report, and `harness_duplicate_definitions` is
structural (it needs a duplicate planted, not a renamed section) — but
neither is covered by the sweep.

**FIXED here**: `snapshot_path_drift` is wired into `all_problems`, so
the CI entry point now catches the drift it is written to catch.  The
fix is one line, and it is verified by planting the drift and watching
`all_problems` go from quiet to loud:

```
BASELINE all_problems:  ['the inventory module is not importable']
PLANTED -> all_problems (the CI entry point):
    the inventory module is not importable
    the report says the conditions are built from .poteto-scratch/textsets;
      the harness reads research/agent-text-ablation-2026-12/textsets
```

**The drift now reaches the CI entry point.**  It did not before.

The fix is also **pinned by a test**, because the two lists drifting
apart is a defect that can recur: `SilentPassTests` now asserts that
every check in the sweep is wired into `all_problems`, and that every
check wired into `all_problems` is either in the sweep or explicitly
listed as not sweepable.  The two that are not sweepable are
`component_diff_drift` — which compares the report's claim against a
real `git diff` of the real repository, so a renamed heading cannot
contradict it — and `harness_duplicate_definitions` — which needs a
duplicate definition *planted* in a harness module.  Each has its own
control in its own test class.

**While fixing it, two of Window 1's own tests were found to be
fragile in the same way the report was**: they hard-coded the count
`63` in the row they plant into, so adding a test to the guard suite
broke them — the same "a hand-typed number rots" defect the new guard
was written to catch.  They now **read** the count out of the report
instead of writing it, so the guard suite can grow without breaking
its own tests.

### 11.8 What this pass found, in summary

| # | Finding | Where | Status |
|---|---|---|---|
| 1 | The report named a snapshot path that is not in the delivery (`.poteto-scratch/textsets/`) | `docs/design/agent-text-audit.md` §3 | **FIXED by Window 1**; verified here |
| 2 | The results table's row for the check script stated a test count it cannot have ("52 tests") | `docs/design/agent-text-audit.md` §8 | **FIXED by Window 1**; verified here |
| 3 | The first `suite_count_drift` counted every class, not the classes the runner collects, and would have failed a correct report (21595 vs 21531) | the guard, in flight | **FIXED before it landed** |
| 4 | The first `suite_count_drift` defined `_count_test_methods` twice, byte-identically | the guard, in flight | **FIXED before it landed** |
| 5 | `harness_duplicate_definitions` cannot see a duplicate in the guard module itself | `tests/agent_text_measurements.py` | **FIXED** — §12 |
| 6 | The report's enumeration of the diff omits `.github/workflows` | `docs/design/agent-text-audit.md` §8 | **REPORTED, not fixed** — Window 1 is mid-commit on the file |
| 7 | The scorecard's blind-judge and instruction-token columns are read by no guard | `tests/agent_text_measurements.py` | **REPORTED, not fixed** — §10.8 |
| 8 | `snapshot_path_drift` was in the silent-pass sweep but **not wired into `all_problems`**, so CI never ran it | `tests/agent_text_measurements.py` | **FIXED here** — §11.7 |

### 11.9 Window 1 closed the two gaps this window reported

`1651ed0d` and `ff0fa82d` landed while this pass was running, and they
close the two gaps §10.8 and §11.5 reported:

| Gap reported | Closed by | How |
|---|---|---|
| The scorecard's blind-judge and instruction-token columns are read by no guard (§10.8) | `1651ed0d` | `scorecard_columns_drift` reads both columns out of the scorecard and holds them to the runs |
| The report's enumeration of the diff omits `.github/workflows` (§11.5) | `ff0fa82d` | `diff_scope_drift` derives the top-level AREAS the diff touches and requires each to be named |

Both were measured here, and both are non-vacuous:

| Guard | Planted | Caught? |
|---|---|---|
| `scorecard_columns_drift` | `A-full`'s blind-judge median 94.0 → 95.0 | yes — "the runs give 94.0" |
| `scorecard_columns_drift` | `A-full`'s instruction tokens 1456 → 1457 | yes — "the runs record 1456" |
| `diff_scope_drift` | the report stops naming "CI workflow" | yes — "the diff touches .github" |
| `diff_scope_drift` | the enumeration stops naming the `docs/` area (the wrapped `the\nreport`) | yes — "the diff touches docs" |
| `diff_scope_drift` | the report stops naming "ablation harness" | yes — "the diff touches research" |
| `diff_scope_drift` | the report stops naming "the audit's own tests" | yes — "the diff touches tests" |
| `pruning_before_drift` | `CLAUDE.md`'s before-size 4625 → 4626 | yes — "commit 80d8eef6 says 4625" |
| `pruning_breakdown_drift` | the three bullets' total 216 → 130 | yes — "the diff says 216" |
| `pruning_breakdown_drift` | the pointer's cost 90 → 60 | yes — "the diff says 90" |

`1651ed0d`'s "the before column was hand-typed and checked by nobody"
is also a real defect that was real: the "after" column was checked
against the working tree, and the "before" column — the number the
reader has no other way to confirm — was not checked at all.  The
guard reads the commit the report names (`80d8eef6`) rather than
guessing it, so it cannot drift from the claim.

**The wiring invariant now holds.**  Measured against the source:

| | count |
|---|---|
| checks in the silent-pass sweep | 17 |
| checks wired into `all_problems` | 19 |
| explicitly not sweepable | 2 (`component_diff_drift`, `harness_duplicate_definitions`) |
| **in the sweep but not wired** | **none** |
| **wired but neither swept nor exempt** | **none** |

The fix in §11.7 is what made this measurable: the two lists are now
held to each other by a test, so they cannot drift apart again.

---

## 12. Finding 5, closed: the duplicate guard could not see itself

Finding 5 in §11.8 was:

> `harness_duplicate_definitions` cannot see a duplicate in the guard
> module itself | `tests/agent_text_measurements.py` | **REPORTED, not
> fixed** — a new slice

This section records what the new slice measured and changed.

### 12.1 The blind spot, exactly

The check walked ONE directory:

```python
harness = root / "research" / "agent-text-ablation-2026-12"
for path in sorted(harness.glob("*.py")):
```

and returned `[]` when that directory was absent.  So it could not see a
duplicate definition in `tests/agent_text_measurements.py` — the module
that contains it.  §11.3 recorded that this was not hypothetical:
`_count_test_methods` was defined twice in that file, at lines 1335 and
1354, with byte-identical bodies.

The repository-wide scan in `tests/test_duplicate_definitions.py` DID
catch that duplicate — by luck of placement, because the guard module
happens to live in `tests/`, which that scan walks.  Nothing about the
design made that true.

### 12.2 A second gap, in the other guard

Measuring the other guard's coverage against `git ls-files`:

| Guard | Surface it read | Missed |
|---|---|---|
| `tests/test_duplicate_definitions.py` | `components/`, `tests/`, `tools/`, `scripts/`, `examples/` | `research/` (261), `benchmarks/` (37), `docs/` (1) — **299 of 3,626 tracked Python files** |
| `harness_duplicate_definitions` | `research/agent-text-ablation-2026-12/` only | everything else, including the guard module itself |

Both gaps were invisible for the same reason: **the checks PASSED.**  The
rule holds on the part each scan looked at, so the uncovered part was
never in question.  This is the audit's own recurring failure mode in a
new shape — a guard whose failure mode was SILENCE, at the level of
coverage rather than of behaviour.

### 12.3 What the slice changed

* The repository-wide scan now walks **every tracked Python file**, and
  its coverage is asserted against `git ls-files` in a test
  (`ScanCoverageTests`).  A directory added later cannot fall out of it
  silently — which is exactly how `research/` and `benchmarks/` fell out
  of it in the first place.
* `harness_duplicate_definitions` now reads the **instrument**: the
  ablation harness AND the audit's own `tests/` directory, which is
  where the guard module lives.  It can therefore see itself.

The scope split is deliberate and measured.  Parsing every Python file in
the repository takes two to three minutes (133 s and 181 s on two runs),
so the CLI check reads the instrument and the whole-tree coverage lives
in the test suite, which runs it once.

### 12.4 The re-measurement

Over the widened surface, at the commit this section measured
(`f5bc68bf`):

* **3,626** tracked Python files;
* **3,626** of them parse — zero unparseable;
* **ZERO** define a top-level name twice.

So the widened scan finds no new defect.  The previous "zero duplicates"
was a statement about 3,327 files wearing the label of a statement about
3,626.  The slice closed a blind spot rather than fixing a bug, and
says so.

**Re-measured at the final tip `cfff720c`, the rule still holds over
3,630 files — zero unparseable, zero modules defining a top-level name
twice — while the denominator the report states has gone stale.**  See
§14.7.1.

Three files rebind a top-level **assignment**: `MOD` twice in two
runtime test files, and `x` five times in
`research/nextgen-continuity-2026-09/a-line-evidence-window/A-P0-TCONTRACT-REVIEW-2/independent_probes.py`.
That is ordinary Python — rebinding a variable is not shadowing a
definition, and the first value is not dead code.  The rule both guards
pin is about DEFINITIONS.

### 12.5 The controls

| Control | Planted | Caught? |
|---|---|---|
| `HarnessSelfBlindnessTests` | a second copy of `_flattened` in the guard module | yes — "the module tests/agent_text_measurements.py defines _flattened 2 times" |
| `HarnessSelfBlindnessTests` | the same plant, with the harness directory ABSENT | yes — the check does not go quiet when there is nothing else to look at |
| `ScanCoverageTests` | the widened scan reverted to five directories | yes — "these tracked Python files are not scanned" (299 of them) |
| `GuardHonestyTests` | a duplicate planted in a newly-covered directory | yes — the offender is the planted file |

The second control is the one that matters most, because it addresses
the failure mode directly: the blind version returned `[]` when the
harness directory was absent, so "the check reported nothing" and "the
check found nothing" were the same observation.

---

## 13. Independent verification of the duplicate-guard slice, 2026-12-10

§12 above is Window 1's account of the slice that closed Finding 5.  This
section is this window's independent verification of it: every claim
re-measured from a **detached worktree at the landed commit**, not from
the working tree the work was done in.

The commits verified, in order:

| Commit | What it claims |
|---|---|
| `f4d53450` | the duplicate guard could not see itself |
| `31a8e11e` | the instrument's own check reads the instrument |
| `0c63a9e6` | two duplicate guards, and the blind spot between them |
| `f5bc68bf` | the throwaway trees read the report, they do not restate it |
| `4a6d0729` | the counts, re-measured |
| `5c30216f` | rewrap the scan's scope note |

### 13.1 The coverage claim, reproduced independently

The slice claims the repository-wide scan now reaches `research/` and
`benchmarks/`, and that the previous gap was 299 of 3,626 tracked Python
files.  Measured in a detached worktree at `f5bc68bf`, from git's own
index and by walking the tree with code that shares nothing with the
guard:

```
tracked .py files: 3626
per top dir: {'components': 3278, 'research': 261, 'tests': 39,
              'benchmarks': 37, 'scripts': 6, 'examples': 4, 'docs': 1}
scan covers: 3626
UNCOVERED tracked files: 0
```

and the pre-slice gap, reconstructed by walking the five directories the
scan used to name:

```
OLD scan coverage: 3327 of 3626 tracked
OLD missed: 299 {'benchmarks': 37, 'docs': 1, 'research': 261}
```

**Both figures reproduce exactly** — 3,626 tracked, 299 missed, split
37 / 1 / 261.  The brief's own figures (`research/` 250 files outside the
harness, `benchmarks/` 37) also check out: `research/` holds 261 tracked
Python files, of which 11 are the harness itself, leaving 250.

**These are the figures as measured at `f5bc68bf`, and they are kept as
the record of that pass.**  The denominator has since moved — the tree
now holds 3,630 tracked Python files, and the OLD scan covered 3,331 of
them and still missed the same 299.  §14.7.1 gives the current numbers
and the drift that caused them.

### 13.2 The zero-duplicate measurement, reproduced independently

A census over every tracked Python file, counting top-level `def` and
`class` names defined more than once, with code that does not import the
guard:

```
unparseable: 0
duplicate top-level DEFINITIONS over all tracked .py: 0
```

**Zero duplicates, zero unparseable files** — the slice's claim, on all
3,626 files, confirmed.

The slice also claims that three files rebind a top-level **assignment**,
which is ordinary Python and not the rule the guards pin.  Verified
independently by counting top-level `ast.Assign` targets:

```
('components/northstar-agent-runtime/tests/test_cirl.py', 'MOD', 2)
('components/northstar-agent-runtime/tests/test_ida.py', 'MOD', 2)
('research/nextgen-continuity-2026-09/a-line-evidence-window/
 A-P0-TCONTRACT-REVIEW-2/independent_probes.py', 'x', 5)
```

Three files, `MOD` twice in two runtime test files, `x` five times in the
research file — **exactly as stated**.

### 13.3 The self-blindness fix, shown able to fail

The brief's demand: *plant a duplicate inside the guard module itself
and confirm the harness catches it, then remove the plant*.  The plant
was made on a **copy** of the tree; the shared tree was never mutated.

```python
# probe tree: tests/agent_text_measurements.py + the harness
BASELINE: []
PLANTED (a second definition of _count_test_methods) ->
  ['the module tests/agent_text_measurements.py defines _count_test_methods
    2 times; the copy that runs depends on where in the file it sits, so
    the module is not the thing it appears to be']
```

**Caught, and the message names both the file and the duplicated
definition.**  The plant was then removed by re-copying the pristine
module, and the baseline went back to `[]`.

Two further probes, because the failure mode this slice exists to close
is SILENCE:

* **With the harness directory deleted** — the check still reports the
  duplicate.  The blind version returned `[]` when the harness was
  absent, so "the check reported nothing" and "the check found nothing"
  were the same observation.  They are now distinguishable.
* **Through the CLI**, the way CI invokes it (`python3
  tests/agent_text_measurements.py`) against the planted tree: the
  duplicate line is printed and **the exit status is 1**.

One note on the method, because it nearly produced a false negative.  My
first plant added a **new** top-level name (`_planted_probe_dup`) and the
check reported nothing — correctly, because a name defined once is not a
duplicate.  The guard was right and the probe was wrong.  The plant has
to be a **second definition of a name that already exists**, which is
what the check's rule is about.

### 13.4 The wiring invariant

The brief's demand: *the new guards are wired into the sweep/all_problems
invariants (no silent-pass like `snapshot_path_drift` was)*.  Measured at
`f5bc68bf`:

```
swept: 17   wired: 19   exempt: ['component_diff_drift', 'harness_duplicate_definitions']
swept but NOT wired:                 []
wired but not swept, NOT exempt:     []
harness_duplicate_definitions wired? True
```

**Zero drift in either direction.**  The duplicate guard is wired into
`all_problems` — the CI entry point — and it is explicitly exempted from
the *silent-pass sweep*, which is correct: the sweep renames report
sections to prove each check complains, and the duplicate check reads
modules, not report sections.  The exemption is declared in one place
and the invariant test holds both lists to each other.

### 13.5 The controls, run independently

Window 1's §12.5 lists four controls.  Each was re-run here, on a
probe copy rather than by trusting the report.

| Control | How it was run here | Result |
|---|---|---|
| A duplicate in the guard module is reported | second `_count_test_methods` definition planted in a copied `tests/agent_text_measurements.py` | **caught**, message names the file and the name |
| The same, with the harness ABSENT | the harness directory deleted from the probe tree | **still caught** — not silent |
| The widened scan reverted to five directories | `SOURCE_DIRS` reverted in a copied test module, inside a fresh `git init` repo so `git ls-files` works | **RED**: "these tracked Python files are not scanned, so a duplicate definition in them is invisible" (298 listed) |
| A duplicate planted in a newly covered directory | the slice's own `GuardHonestyTests` | **passes** |

The third control needed a correction to run: outside a git repository
`git ls-files` exits 128 and the test **errors** rather than failing.
That is a weakness in the control's diagnostics, not in the guard — the
guard is right, and the test still goes red — but it means the control
reports "error" rather than "the coverage assertion failed" unless the
probe tree happens to be a repository.  Noted, not fixed: it is a
test-diagnostic nicety, and the assertion it protects is sound.

### 13.6 A discrepancy the slice's own report did not record

**The commit `0c63a9e6` is RED in a fresh worktree.**  Measured in a
detached worktree at `0c63a9e6`:

```
Ran 458 tests
FAILED (failures=2)
  FAIL: test_the_real_tree_is_quiet (check='suite_count_drift')
        'the results table names a suite that is not in the tree:
         tests/test_duplicate_definitions.py'
  FAIL: test_northstar_delivered_patch_passes_clean_fixture_evaluation
```

The slice added a row to the report's results table
(`tests/test_duplicate_definitions.py`) but the sweep's throwaway trees
listed the files to copy **by hand**, so the list did not follow the
report.  The suite-count check then complained about a suite that IS in
the tree — and the complaint was a **false positive**, caused by the
test's own copy drifting from its source.

This is the batch's own defect class — *a copy that drifts from its
source* — with the copy in the TEST rather than in the report.  The
report's §8 row said "457 pass, 1 fail"; the truth at that commit was
**456 pass, 2 fail** in a clean tree.

Window 1 found this independently and fixed it in `f5bc68bf`, by
**reading** the suite list from the report rather than writing it beside
it.  Verified at `f5bc68bf`: the sweep is green in a fresh worktree, the
derived list is

```
['tests/agent_text_vocabulary.py', 'tests/agent_text_rules.py',
 'tests/agent_text_measurements.py', 'tests/test_agent_text_ablation_reachability.py',
 'tests/test_agent_text_measurements.py', 'tests/test_agent_text_inventory.py',
 'tests/test_agent_text_rules.py', 'tests/test_agent_text_vocabulary.py',
 'tests/test_duplicate_definitions.py']
```

— every suite the table names — and the control fires: a row planted
**inside** the table for a suite not in the tree is reported ("the
results table names a suite that is not in the tree:
tests/test_not_in_the_tree.py").

This window's lesson, which the slice did not draw explicitly: **the
slice's own report was measured in the working tree, not in the commit.**
The working tree had the new file; a fresh worktree of the commit did
not.  A count measured where the work happens is not a measurement of
the commit.

### 13.7 The stale count, and the count that moved after it was written

At `f5bc68bf` the report's §8 row read "458 tests".  The tree at that
commit holds **460**:

```
REPO TOTAL at 0c63a9e6: 458
REPO TOTAL at f5bc68bf: 460
```

Window 1 corrected it in `4a6d0729` to "460 tests, 459 pass, 1 fail",
and `5c30216f` propagated the figure into my §10/§11 tables.  Both match
the tree.

One structural note: the report's row for the repository suite itself —
`| `tests/` (repository documentation, 460 tests) |` — is **not checked by
any guard**.  `suite_count_drift` treats a directory row as a component
suite and skips it ("measured, not derived"), so the repository's own
total is a hand-typed number that no test recomputes.  It was correct
here only because Window 1 re-measured it by hand after adding tests.
A guard that recomputed the repository total from the discovered suite
would catch the drift that cost two rounds of correction here.  Reported
as a gap, not built — it is a new guard, and new guards are Window 1's
job.

### 13.8 This window's own stale number: the doc-build markdown count

Every earlier revision of this report stated the doc-build result as
"220 markdown files", and later as "222".  Both are wrong.  The figure
was measured in the **shared working tree**, which contains four
`.pytest_cache/README.md` files (pytest's own, not in the repository) and
three untracked `docs/` files.  `tests/docbuild.py` excludes
`.poteto-scratch`, `node_modules` and `.git` from the link check — but
**not** `.pytest_cache`.

Measured in a clean worktree at `5c30216f`:

```
$ python3 tests/docbuild.py verify
api pages: 8 components, modules 1167
markdown files checked: 215
documentation build OK (fresh + links resolve)
```

and independently from git's index — 732 tracked `.md` files, of which
**215** survive the exclusions, at every commit from `8eb1a8a8` to
`5c30216f`.

The **component and module counts (8 and 1167) were always right**; only
the markdown count was contaminated, and it is corrected throughout this
report to **215**.  The rows that recorded the contaminated figure are
marked as such rather than silently rewritten, because the difference
between "220" and "215" is itself the finding: a number measured in the
tree where the work happens is not a measurement of the commit.

### 13.9 Suite state at the landed HEAD

Measured in a detached worktree at `5c30216f`:

| Suite | Result |
|---|---|
| Repository `tests/` | **460 tests, 459 pass, 1 fail** — the pre-existing `test_code_task_pack` fixture failure |
| `tests/test_agent_text_measurements.py` | **81 tests** |
| `tests/test_duplicate_definitions.py` | **15 tests** |
| `tests/test_agent_text_ablation_reachability.py` | 35 tests |
| `tests/test_agent_text_inventory.py` | 22 tests |
| `tests/test_agent_text_rules.py` | 12 tests |
| `tests/test_agent_text_vocabulary.py` | 10 tests |
| agent-text guards (22 + 35 + 12 + 10 + 81) | **160 tests, all OK** |
| `python3 tests/agent_text_vocabulary.py` | **OK** — 19 subsystems, 9 boundaries, 16 attack classes |
| `python3 tests/agent_text_rules.py` | **OK** |
| `python3 tests/agent_text_measurements.py` | **OK** |
| Governance bench | `budget 3/3, denial 24/26, injection 11/11, metrics 118/121, redteam 7/8` — **identical to the recorded baseline** |
| Doc build | **OK** — 8 components, 1167 modules, **215** markdown files |

Every per-suite count in the report's §8 results table was re-measured
and matches: 81, 15, 35, 22, 12, 10.

### 13.10 What this pass found, in summary

| # | Finding | Where | Status |
|---|---|---|---|
| 1 | `0c63a9e6` is RED in a fresh worktree (2 failures, not 1) — the sweep's hand-written file list drifted from the report | `tests/test_agent_text_measurements.py` | **FIXED by Window 1** in `f5bc68bf`; verified here |
| 2 | The report's repository total was "458 tests" when the tree held 460 | `docs/design/agent-text-audit.md` §8 | **FIXED by Window 1** in `4a6d0729`; verified here |
| 3 | This report's doc-build markdown count was 220/222 when the clean tree gives 215 | this file | **FIXED here** — §13.8 |
| 4 | The repository's own test total is stated in the report and checked by **no** guard — a directory row is skipped as "measured, not derived" | `tests/agent_text_measurements.py` | **FIXED by Window 1** in `fa8642af` — guard `repository_total_drift`, wired into `all_problems`; verified here |
| 5 | The coverage-revert control *errors* rather than *fails* outside a git repository, because `git ls-files` exits 128 | `tests/test_duplicate_definitions.py` | **FIXED by Window 1** in `fa8642af` — the git call is explicit and its failure is an assertion; verified here |
| 6 | The slice's own report was measured in the working tree, not in the commit — the same failure mode this window corrected in its own §13.8 | `docs/design/agent-text-verification.md` §12 | closed by `f5bc68bf` |

Nothing else is open.  The two gaps this window reported in §11.9 —
the missing `research/` and `benchmarks/` coverage, and the guard's
inability to see itself — are both **closed and independently
verified**.

---

## 14. End-to-end regression verification at the delivered HEAD, 2026-12-11

The round-2 brief pinned the verification at `54c1e01f` and asked for a
full re-measurement there.  **The branch moved three times while the
measurement was in progress**, and the pin was re-taken at each new
tip, so the numbers below are at the HEAD that was current when each
was taken:

| Pin | When | What it was |
|---|---|---|
| `54c1e01f` | 08:15 | the brief's pin — duplicate-guard slice verified |
| `0c6d04d4` | 09:05 | this window's history-vs-object-store fix |
| `5a7187ff` | 10:48 | **Window 1**: the seccomp probe fix (`seek(0)`) |
| `0bc201b4` | 12:50 | **Window 1**: the component-diff guard's re-wording blind spot |
| `5718ef72` | 17:11 | **Window 1**: the CI-extra guard, the /tmp fixture, the bench's live legs |
| `cfff720c` | 17:39 | **Window 1**: the scope claim's count derived, the files table |

Every measurement below was taken in a **detached worktree** at the
commit named, never in the shared tree, so Window 1's concurrent edits
could not contaminate any of them.

**A note on the pins.**  The branch moved **six** times during this
measurement, and the last three moves were Window 1 landing fixes for
defects this window had *reported* — the bench's live legs, the
host-caused test failures, the scope claim's count.  The pin was
re-taken at each tip, and **the final table (§14.4) is at `cfff720c`**,
which is the tip at the end of this window's turn.  The intermediate
pins are recorded because **each one is a delivery state**, and the
delivery state at each of them was measured.

### 14.1 The finding that mattered: the DELIVERED BUNDLE was red

At the brief's pin `54c1e01f` the working tree was green and the
**delivery was not**.  Running the repository suite in a *clone of the
bundle* — not in the working tree — gave **460 tests, 8 failures**.

The root cause was a single sentence.  The audit report said the
pre-pruning snapshot was "byte-identical to commit `80d8eef6`", and
`80d8eef6` is a commit on the branch `fix/verify-skill-body-on-read`:
it carries exactly the snapshot's four blobs, so the report's byte
claims (4625 / 12364 / 2741 / 2153) are **true**, but it is **not an
ancestor of the batch branch**, so `git bundle create` does not carry
it and the parent's clone cannot resolve it.  In the clone,
`pruning_before_drift` and `pruning_breakdown_drift` therefore both
reported *"the report names no commit"*, and three of their four
planted-drift controls failed for that reason instead of for the drift
they planted.

The working tree passed because the shared repository's object store
holds every branch's objects.  **That is invisible to every check and
every run in the working tree** — the defect only exists in the
delivery.

The fix named `cfd554fb` instead.  All four candidates (`80d8eef6`,
`78656bae`, `2138fff8^`, and the shipped `textsets/`) are the **same
blob** for all four files (`232d54b4`, `869cce08`, `e4d2d767`,
`5c825dc1`), so naming a commit that the branch and the bundle both
carry changes nothing about the claim and makes it checkable.

The report was **corrected rather than quietly amended** — the old
commit is still named, with the reason it could not be used.

### 14.2 The guard that makes this class of defect impossible to ship again

`pruning_before_drift` asked *"does the commit the report names
exist?"* — and answered it with the **object store**.  The object store
is not a property of the branch: whether a commit is in it depends on
which branches the machine has fetched, so the same commit gives
different answers in a working tree and in a clone.  Ancestry is a
property of the branch alone, and ancestry is what determines whether
the delivery can verify the claim.

So the guard now asks **history first**:

```
the report names commit 80d8eef6 for the pre-pruning snapshot, but that
commit is not in this branch's history: the commit exists on this machine
but on another branch, so a bundle of this branch does not carry it.  So a
delivery bundle of this branch cannot verify the claim, and every check
that reads it fails in the clone the parent receives
```

The object store is consulted only afterwards, to say *which* of the
two cases it found.  The new guard `snapshot_commit_is_in_history` is
wired into `all_problems`, and it is listed `NOT_SWEEPABLE` with its
reason: it compares the commit the report names against the branch's
real history, so contradicting it means naming a commit that is not an
ancestor of HEAD — a rename cannot do that.

Its control is worth naming because it was **wrong twice** before it
was right.  The first version planted `80d8eef6` and asserted on the
message *"does not exist at all"*, which is what the guard said in the
working tree — and in the clone the guard said something else, because
the commit is absent from a clone's object store.  The control now
asserts the phrase that holds in **both** trees (*"not in this
branch's history"*) and lets the other half of the message vary,
because that half is exactly the part that legitimately varies.

**Re-verified at the final tip `cfff720c`, in a clone, by planting the
defect in a COPY of the tree** (never the shared tree — the rule that
applies to every probe in this batch):

```
$ python3 -c "... m.snapshot_commit_is_in_history(Path('.'))"
[]                                     # clean tree: quiet

$ # plant the original defect: name the non-ancestor commit
$ python3 -c "... m.snapshot_commit_is_in_history(Path('.'))"
 - the report names commit 80d8eef6 for the pre-pruning snapshot, but
   that commit is not in this branch's history: the commit does not exist
   in this repository at all.  So a delivery bundle of this branch cannot
   verify the claim, and every check that reads it fails in the clone the
   parent receives

$ git checkout -- docs/design/agent-text-audit.md
$ python3 -c "... m.snapshot_commit_is_in_history(Path('.'))"
[]                                     # restored: quiet again
```

**The guard is shown able to fail, fails loudly, and goes quiet when
the defect is taken away.**  A guard that has never been seen to fail
is not a guard; it is a comment that runs.

**And the fix it protects is byte-exact.**  The audit report now names
`cfd554fb`, and the four snapshot blobs are that commit's, by hash:

| Path | `cfd554fb` blob | snapshot blob | |
|---|---|---|---|
| `CLAUDE.md` | `232d54b4` | `232d54b4` | identical |
| `skills/security-audit/SKILL.md` | `869cce08` | `869cce08` | identical |
| `.claude/skills/northstar-batch/SKILL.md` | `e4d2d767` | `e4d2d767` | identical |
| `.claude/skills/northstar-verify/SKILL.md` | `5c825dc1` | `5c825dc1` | identical |

Sizes 4625 / 12364 / 2741 / 2153 — the four numbers the audit's pruning
report quotes as the "before" figures.  And `cfd554fb` **is** an
ancestor of `cfff720c`, so the bundle carries it; the commit the report
used to name, `80d8eef6`, is **absent from this clone entirely**
(`fatal: Not a valid object name`) — which is exactly why the delivery
was red.

### 14.3 The bundle, verified the way the parent receives it

At each tip the bundle was created, listed, verified, cloned, and the
suite was run **in the clone**:

| Tip | `git bundle verify` | Clone HEAD | Repository suite in the clone |
|---|---|---|---|
| `54c1e01f` | okay, complete history | matches | 460 tests, **8 failures** ← the defect |
| `9adeaa0d` (fix) | okay, complete history | matches | 477 tests, **2 failures** |
| `0c6d04d4` | okay, complete history | matches | 477 tests, **1 failure** (the pre-existing one) |
| `0bc201b4` | okay, complete history | matches | **478 tests, 478 pass, 0 fail** |
| `5718ef72` | okay, complete history | matches | 479 tests, **4 failures** ← Window 1's new guard + the report's total not yet updated |
| `cfff720c` | okay, complete history | matches | **485 tests, 485 pass, 0 fail** |
| `c97e99b6` | okay, complete history | matches | **485 tests, 485 pass, 0 fail** |
| `c7b7e91d` | okay, complete history | matches | **485 tests, 485 pass, 0 fail** |
| `6cff8f9f` (final) | okay, complete history | matches | **485 tests, 485 pass, 0 fail** |

**The final delivery was verified six times, from six independent
clones.**  One clone of the bundle at `cfff720c` gave **485 passed,
6257 subtests** (581.80 s); the bundle regenerated at this window's own
tip (`7f3e4b65`) and cloned again gave **485 passed, 6257 subtests**
(774.97 s); the bundle regenerated at the tip after that (`02db9c79`)
and cloned a third time gave **485 passed, 6257 subtests** (416.82 s);
the bundle regenerated at `c97e99b6` and cloned a fourth time gave
**485 passed, 6257 subtests** (78.12 s); the bundle regenerated at
`c7b7e91d` and cloned a fifth time gave **485 passed, 6257 subtests**
(78.75 s); and the bundle regenerated at the final tip `6cff8f9f` and
cloned a sixth time gave **485 passed, 6257 subtests** (83.98 s).
`git rev-list --objects --all | grep '\.bundle$' | wc -l` = **0** in
that clone: the bundle carries no bundle.

At the final tip the byte-identity check was tightened from a file-list
comparison to a **blob-hash** comparison of every tracked file:

```
$ git ls-files -s | sort > /tmp/a.lst     # working tree, 5231 files
$ git ls-files -s | sort > /tmp/b.lst     # clone of the bundle
$ diff /tmp/a.lst /tmp/b.lst && echo "ALL BLOBS IDENTICAL"
ALL BLOBS IDENTICAL
```

A file-list comparison shows the same *paths* exist; only a blob-hash
comparison shows they hold the same *bytes*, which is what the parent
actually receives.

**And the final clone was checked end to end, not just for the
repository suite.**  In the clone at `6cff8f9f`:

| check | result |
|---|---|
| repository suite (`pytest`) | **485 passed, 0 failed**, 6257 subtests |
| repository suite (`unittest discover`) | **485 tests, OK** |
| guard suites | 12 / 10 / 18 / 99 / 9 / 37 — all OK |
| `all_problems` | **0** |
| `make bench` | **169/169 passed, 0 failed** — budget 3/3, denial 26/26, injection 11/11, metrics 121/121, redteam 8/8 |
| doc build | **OK** — 8 components, 1167 modules, 215 markdown files |
| seven component suites | 53 / 57 / 54 / 94 / 37 / 231 / 67 — all OK |

**The `54c1e01f` row is reproduced, not remembered.**  A bundle was
built at that commit specifically (`git update-ref` to a temporary ref,
so the bundle carries that tip), cloned, and the suite run in the
clone: **460 tests, 8 failures**, of which seven are the pruning
checks failing for the one root cause and one is the pre-existing
`test_code_task_pack` failure.

### 14.4 Suite state at the final pinned HEAD `cfff720c`, and at this window's tip `74e4ed29`

`cfff720c` is the tip Window 1's code reached; `74e4ed29` is this
window's final tip, and the two differ only in this report.  Every row
below was measured **this turn**, in a detached worktree at `cfff720c`
or in a clone of the delivery bundle at `cfff720c` or at this window's
own tip — not carried over from an earlier pass.

| Suite | Result |
|---|---|
| Repository `tests/` (pytest) | **485 passed, 0 failed**, 6257 subtests |
| Repository `tests/` in a **clone of the delivery bundle** | **485 passed, 0 failed** |
| Runtime component (pytest), paired run at low load | **31,654 passed, 3 failed**, 13 skipped, 1040 subtests |
| Runtime component (pytest), earlier run under load | 31,650 passed, **7 failed**, 13 skipped, 1040 subtests † |
| Runtime component (unittest discover), paired run at low load | **21,546 tests, 3 failures, 0 errors**, 13 skipped |
| Runtime component (unittest discover), earlier run under load | 21,546 tests, 4 failures, 0 errors, 13 skipped † |
| `northstar-codex-sidecar` | 53 passed |
| `northstar-egress-sidecar` | 57 passed, 7 subtests |
| `northstar-run-contract` | 54 passed, 17 subtests |
| `northstar-run-evidence` | 94 passed, 25 subtests |
| `northstar-host` | 37 passed |
| `northstar-durable-run` | 231 passed, 233 subtests |
| `northstar-agent-interop` | 67 passed, 65 subtests |
| TypeScript face (`sdk-ts`) | 60 tests, 60 pass, 0 fail |
| Governance bench (`make bench`) | `budget 3/3, denial 26/26, injection 11/11, metrics 121/121, redteam 8/8` — **169/169, 0 failed** |
| Doc build | **OK** — 8 components, 1167 modules, **215** markdown files (fresh clone) |

† **The same commit, the same suite, two results — 3 failures and 7
failures — and the difference is the host's load, not the code.**  The
paired runs in §14.5.2 were launched together on a host whose load
average was under 24 and fell to 0.62; the earlier runs were made
while five other suites were running on four CPUs.  The four extra
names are the `test_os_sandbox.py` timing tests, and §14.5.1 shows they
pass at the same commit when run by name.  **A suite's failure count is
a property of the tree AND the host it ran on**, which is why every
comparison in this report is a *paired* one.

**The delivery artefact this window hands over.**  The bundle is at
`/home/muse-newapi/b173-evidence/b173-agent-text-core.bundle`, built
from `batch-173-moltbook-absorb` at `fe203e7a`:

```
$ git bundle verify /home/muse-newapi/b173-evidence/b173-agent-text-core.bundle
/home/muse-newapi/b173-evidence/b173-agent-text-core.bundle is okay
The bundle contains this ref:
fe203e7a07f4c9debb04d11b674f0b2d070228e3 refs/heads/batch-173-moltbook-absorb
The bundle records a complete history.
```

The four paired measurement logs are beside it, in the same directory:
`base-pytest.log`, `base-discover.log`, `tip-pytest.log`,
`tip-discover.log`.  **Nothing was pushed** — the bundle is the
deliverable, for the parent to push.

**The brief's three named suites, and where they actually live.**
The brief asks for "provider, CLI, app-server" suites.  Two of those
names map onto real suites in this repo; the third does not, and
saying so is more useful than quietly substituting something else:

| brief's name | in this repo | result at the final tip |
|---|---|---|
| provider | `tests/test_providers.py` (36), `test_provider_openai_compat.py` (37), `test_provider_retry.py` (74), `test_oauth2_provider.py` (49), `test_oidc_provider.py` (44), `test_saml_provider.py` (22), `test_terraform_provider.py` (28) | **290 passed, 47 subtests, 0 failed** |
| CLI | `tests/test_cli.py` (110), `test_code_cli.py` (10), `test_cli_mcp_workspace_root.py` (1) | **121 passed, 5 subtests, 0 failed** |
| app-server | **does not exist** — `app-server` is a *Codex* surface this repo explicitly does not implement; `docs/dx-benchmark-2026.zh-CN.md:390` records it as a deliberate gap ("差 exec/app-server 长连接协议"), and a repo-wide search finds the term only in that document and in a scratch copy of it | the closest surfaces — `test_sdk.py` (19), `test_api_client_gen.py` (20), `test_sdk_generation.py` (15), `test_http_client.py` (35), `test_mcp_client.py` (93), `test_sidecar_client.py` (42), `test_egress_client.py` (13), `test_integration_sidecar.py` (18) | **255 passed, 58 subtests, 0 failed** |

**The two runners see the same tree and disagree on the count, and the
disagreement is informative.**  `pytest` at the final tip: **31,654
passed, 3 failed**.  `unittest discover` at the same tip: **21,546
tests, 3 failures, 0 errors**.  The counts differ because the runners
count different things (pytest collects standalone test functions and
subtests that `discover` does not see), so "how many tests" is
runner-dependent and only a same-runner comparison carries information.

**The `unittest discover` run is the one that answers the audit
report's question**, because the audit report's runtime row is stated
in `unittest` terms: `21,546 tests, 3 failures, 0 errors`.  Measured
now: **21,546 tests, 3 failures, 0 errors** — the count is exactly
right, the failure count matches, and **the four errors the report's
own history carried are gone**: the two `test_sessions`
transcript-symlink errors (fixed by Window 1's fixture change,
`e24c1c58`) and the two `test_tool_input_schema` errors (fixed by the
skip guard naming both halves of the extra, `27256781`).  **Zero errors
at the final tip.**

**The bench was re-measured from scratch at the final tip**, not read
off an earlier log: `make bench` in the fresh clone gave
`169/169 passed, 0 failed`, and the per-track breakdown was taken from
the run's own lines rather than from a stored summary:

```
budget 3 pass, 0 fail      denial 26 pass, 0 fail
injection 11 pass, 0 fail  metrics 121 pass, 0 fail
redteam 8 pass, 0 fail     total 169 ✓, 0 ✗
```

**The bench is now fully green — 169/169, every track clean.**  It was
163/169 at the base.  The five live-privilege legs that had been
failing were failing because **the bench's own commands were illegal
under the Shell gate it runs behind** — a literal TAB in a `grep`
pattern, a `for` loop, a heredoc — so the gate stopped the command
before the sandbox ran and the leg could never create its marker.  The
failure read as "required path missing", which looks like a host that
cannot do seccomp and is not one.  Window 1 rewrote the commands to
be gate-legal **without relaxing the assertions**, and added
`tests/test_bench_commands_are_gate_legal.py` to keep them legal.

**The doc-build row is 215, and getting it took a clone.**  The working
tree and even a clone that has run pytest report **216** or **217**,
because `pytest` writes `.pytest_cache/README.md` into the component
directory and `tests/docbuild.py` excludes `.poteto-scratch`,
`node_modules` and `.git` but **not** `.pytest_cache`.  Only a clone
that has never run pytest gives 215.  A doc-build count that depends on
whether the build ran before it is a count that means two things.

The agent-text guard suites, each measured individually at the final
tip: `test_agent_text_measurements.py` **99**,
`test_duplicate_definitions.py` **18**,
`test_agent_text_ablation_reachability.py` **35**,
`test_agent_text_inventory.py` **22**, `test_agent_text_rules.py` **12**,
`test_agent_text_vocabulary.py` **10** — all OK.  Every per-suite count
in the audit report's results table matches.

**`all_problems` returns zero at the final tip** — the guard module's
own aggregate, run in the fresh clone:

```
$ python3 -c "import agent_text_measurements as m; print(len(m.all_problems(Path('.'))))"
0
```

### 14.5 The runtime failure set, compared by NAME

Counting failures proves nothing; the same count can hide a fixed
defect and a new one.  The sets were compared by name (`comm` over the
sorted `FAILED` lines):

| | count |
|---|---|
| base commit `1be3b896` | **27 failed** — recorded on a host without `regex`; **24** on a host with it (§14.5.2) |
| `54c1e01f` (the brief's pin) | 26 failed |
| `0bc201b4` | 11 failed |
| `5718ef72` | **3 failed** |
| `cfff720c` (final tip) | **7 failed** under load — 3 of them the same three, 4 of them a load race; **3 failed** on an idle host (§14.5.2) |

**A confound in the base's own numbers, found while re-measuring.**
Window 1 landed `f0e4c69b` during this pass, naming it: the base's
27-name list was recorded on a host **without** the `regex` package, so
three of those names failed there for a missing dependency rather than
for anything in the base's code.  That is checkable, and it checks out:

```
$ ls -l --time-style=+%m-%d_%H:%M ~/.local/lib/python3.14/site-packages/regex/__init__.py
-rw-rw-r-- 1 muse-newapi muse-newapi 75 12-11_16:08 __init__.py
$ ls -l --time-style=+%m-%d_%H:%M b173-tmp/base27.txt
-rw-rw-r-- 1 muse-newapi muse-newapi 1184 12-11_15:48 base27.txt
```

The package landed at **16:08**; the base's 27-name list was written at
**15:48** — twenty minutes earlier, on a host that did not have it.  And
the three base failures say so themselves:

```
E  tool_input_schema.ToolInputSchemaError: pattern validation requires the regex extra
```

**With `regex` installed, those three pass on the base too:**

```
$ python3 -m pytest tests/test_tool_input_schema.py -q -k "draft_2020_local_refs_and_regex_are_supported or pattern_properties_validate_matched_keys or regex_timeout_cannot_be_treated"
3 passed, 22 deselected in 4.27s
```

So the base's *code* was never what was broken there; its host was.
**This window's own §14.5 comparison carries the same confound**, and it
is corrected by re-measuring the base and the tip **together, under the
same host state** — see §14.5.2.

`comm` on the `5718ef72` set against the base set: **24 base failures
fixed, 0 new.**  The three that remain are the three `r8`
commit-attribution tests, which read `~/b173-*.files` manifests whose
slices live on sibling branches — out of this batch's scope, and failing
identically at the base commit.

**That "24" is measured against a list recorded on a host without
`regex`, and it is therefore overstated.**  §14.5.2 re-measures the
base and the tip together, under one host state: the honest figure is
**21 base failures fixed, 0 new, 3 shared** (pytest), and the base's
27-name list was measured on a host where the project's own dependency
was missing.  **Read this section together with §14.5.2 — §14.5.2
supersedes the 24.**

The count fell in three steps, each caused by a named defect:

| step | fixed | by |
|---|---|---|
| 26 → 11 | 15 | the seccomp probe's unrewound filter fd (`5a7187ff`) |
| 11 → 3 | 8 | the `/tmp` fixture collision and the `json-schema` extra's skip guard (`e24c1c58`, `27256781`) |

### 14.5.1 The four extra failures at the final tip are a RACE, not a regression

`5718ef72` measured 3 runtime failures; `cfff720c` measured **7**.  A
count that rose by four is exactly the shape of a regression, so it had
to be settled rather than noted — and the two commits in between
(`009c8e5a`, `cfff720c`) touch **no runtime file** at all:

```
$ git diff --stat 5718ef72 cfff720c
 docs/design/agent-text-audit.md       | 169 ++++++++++++++++++++++++++--------
 tests/agent_text_measurements.py      | 132 +++++++++++++++++++++++++++++++++-
 tests/test_agent_text_measurements.py |  55 +++++++++++
```

The four new names are all in `tests/test_os_sandbox.py`:

```
test_process_backend_enforces_cpu_time_limit
test_process_backend_kills_background_descendant_after_leader_exit
test_process_backend_non_zero_exit_is_a_result_not_a_raise
test_process_backend_pins_cwd_inside_workspace
```

**Re-run by name at the same commit, they pass:**

```
$ python3 -m pytest tests/test_os_sandbox.py -q -k process_backend
16 passed, 41 deselected in 9.50s
$ python3 -m pytest tests/test_os_sandbox.py -q
55 passed, 2 skipped, 5 subtests passed in 14.10s
```

**The `unittest discover` run at the same tip agrees.**  It reports the
four failures by name —

```
FAIL: test_process_backend_enforces_cpu_time_limit (test_os_sandbox...)
FAIL: test_a_slices_own_commits_carry_every_manifest_file (test_r8_...)
FAIL: test_every_slice_owns_a_commit_the_referee_can_find (test_r8_...)
FAIL: test_the_manifest_named_test_file_is_not_the_only_thing_kept (test_r8_...)
Ran 21546 tests in 2130.795s
FAILED (failures=4, skipped=13)
```

— and re-running the `os_sandbox` one by name at that commit gives
`16 passed`.  Two runners, two counts, one verdict: **race**.

**The mechanism is load, not code.**  The failures are timing
assertions — `AssertionError: -15 != 0` (the child was killed by the
wall-clock timeout before the CPU ceiling could fire) and
`AssertionError: True is not false : CPU ceiling should fire before the
wall-clock timeout`.  During the full-suite run this host's load average
was **68 / 147 / 169** (1 / 5 / 15 minute), because other windows run
full pytest suites concurrently.  A test that asserts a CPU limit fires
*before* a wall-clock limit cannot hold when the machine is oversubscribed
many times over: the process is descheduled long enough for the wall
clock to expire first.

So the correct verdict is **RACE**, not regression, and the discipline
that settles it is the one that applies to every failure in this
report: a test that fails in the suite but passes in isolation is a
race; re-run it by name before calling the step failed.

**This is reported, not fixed** — the fix belongs to the test's own
slice, and widening the wall-clock margin or removing the assertion
would be a change to someone else's slice under a load this window did
not create.  It is listed here so that whoever reads "7 failed" knows
that **3 are the slice's standing sibling-branch failures and 4 are
this host's load**, and that the same file is green when it is given
room to breathe.

**The stored baseline list this report carried was itself stale, and it
was stale in BOTH directions.**  The list in §13 has 26 names.  Re-
running the base commit `1be3b896` gives **27**.  Comparing the two
sets by name:

* **one** name in the stored list is not in the base run:
  `test_shell_handler_runs_and_labels_backend` — the base run has it,
  the stored list does not;
* **four** names in the stored list are not in the base run:
  `test_allow_tool_shell_runs_inside_the_process_sandbox`,
  `test_landlock_really_blocks_a_write`,
  `test_nested_enum_does_not_confuse_booleans_and_numbers`,
  `test_shell_handler_non_zero_exit_is_not_is_error` — all four **pass**
  at the base commit in isolation (measured);
* **five** names in the base run are not in the stored list: the two
  `r8` commit-attribution tests, the `r8` filter-semantics test, and
  the two transcript-symlink tests.

**The provenance is more interesting than it first looks, and the first
explanation was wrong.**  The stored list was measured on **2026-11-19**
at commit **`e3aa9c57`** (`B173 scope-verb-canonical: the design doc`),
which **is** an ancestor of the base `1be3b896` — six commits precede
it.  So this is not a comparison against a foreign tree; it is against
the same branch, six commits earlier.

But re-running **that same commit today** gives **25 failed, 31,566
passed** — while the stored list from 2026-11-19 has **26** names, and
**the two lists differ in eight places in both directions**.  The names
that come and go include `test_h_two_consecutive_runs_agree` (the
wall-clock flake of §14.6) and
`test_process_backend_enforces_cpu_time_limit` (a load-sensitive
timeout test), and the four that the stored list has and today's run
does not **pass at the base commit in isolation** (measured).

**So the failure set at a fixed commit is not stable across days on
this host.**  A "baseline" is therefore only meaningful when it was
measured the same day, the same way, under the same load — and the
stored list is 22 days old.  Comparing a today-measured HEAD against
it would prove nothing, because the list's own content is not a
property of the tree.

The comparison in this section is therefore made **only** between two
runs made **today, the same way**: the base commit `1be3b896`
re-measured today (27) and the final tip `5718ef72` (3).  That
comparison is the only one that carries information, and it is the one
this section makes.  (The final tip `cfff720c` measured 7 — the same 3
plus 4 load-induced timing races, §14.5.1.)

The five names the base run has and the stored list lacks fail at the
base commit for reasons that have nothing to do with this batch:

* the two `r8` attribution tests read `~/b173-*.files` manifests whose
  slices live on sibling branches, so a tree without those branches
  cannot satisfy them (measured: the assertion lists ten slices as
  having no commit the referee can find);
* the two transcript-symlink tests write `root.parent / "outside.jsonl"`
  — `/tmp/outside.jsonl` — and on this host that path is **root-owned**
  (`-rw-r--r-- 1 root root`), so the write raises `PermissionError`
  and the test **errors** rather than fails;
* the `r8` filter-semantics test is environment-dependent in the same
  way.

All of these fail **identically at the base commit** (measured: 5
failed, 64 passed for the three files), so they are not this batch's
failures.  They are a property of the host and of the sibling branches,
and the batch's own change made **24 of the 27** go away.

**Also verified this turn: the two guards Window 1 added in round 5 are
shown able to fail.**

The CI-extra guard (`tests/test_ci_installs_test_extras.py`, added in
`5718ef72`) is what stops the pipeline reading green while five
`test_tool_input_schema.py` guards SKIP.  With the extra removed from
the workflow in a **copy** of the tree, it fails loudly and says what
the skip costs:

```
E  AssertionError: 'json-schema' not found in '- name: Install
   run: | ... pip install -r requirements-test.txt' : the runtime
   component's CI job does not install the json-schema extra, so the
   five tests that guard it SKIP instead of running: the pipeline is
   green without ever measuring them
2 failed, 2 passed
```

Restored, it is 4 passed.  The gate-legality guard
(`tests/test_bench_commands_are_gate_legal.py`, added in `69ec9344`) is
6 passed, 12 subtests — it is what keeps the bench's own commands legal
under the gate the bench runs behind, which is what makes the bench's
169/169 mean anything.

### 14.5.2 The paired base-vs-tip measurement, under one host state

The confound above is not a rhetorical point; it invalidates any
comparison between a number measured on one host and a number measured
on another.  The only honest form is to measure the base and the tip
**at the same time, on the same host, with the same load**.  So:

| | commit | worktree | runner |
|---|---|---|---|
| base | `1be3b896` | `b173-tmp/p61base` | `pytest -q` |
| tip | `cfff720c` | `b173-tmp/p60` | `pytest -q` |

Both started within seconds of each other, both with `regex` installed,
both on a host whose load average was **0.62** at the end and under 24
at the start — the four runs are symmetric in every respect that could
move a result.

**pytest, paired:**

```
base: 24 failed, 31617 passed, 14 skipped, 1020 subtests passed in 557.10s
tip:   3 failed, 31654 passed, 13 skipped, 1040 subtests passed in 588.14s
```

**unittest discover, paired:**

```
base: Ran 21531 tests in 473.512s — FAILED (failures=13, errors=10, skipped=14)
tip:  Ran 21546 tests in 402.704s — FAILED (failures=3, skipped=13)
```

**Compared by NAME**, which is the only comparison that means anything:

| | base | tip |
|---|---|---|
| pytest | 24 failed | 3 failed |
| pytest — names fixed by the tip | **21** | |
| pytest — names **new** on the tip | **0** | |
| pytest — shared (fail in both) | 3 | 3 |
| discover | 23 items | 3 items |
| discover — names fixed by the tip | **20** | |
| discover — names **new** on the tip | **0** | |
| discover — shared | 3 | 3 |

The three shared names are the same three in both runners, and they are
the `r8` commit-attribution tests:

```
tests/test_r8_commit_attribution.py::CommitSubjectRuleTests::test_a_slices_own_commits_carry_every_manifest_file
tests/test_r8_commit_attribution.py::CommitSubjectRuleTests::test_every_slice_owns_a_commit_the_referee_can_find
tests/test_r8_tests_ran_ownership.py::FilterSemanticsTests::test_the_manifest_named_test_file_is_not_the_only_thing_kept
```

**And the paired base run explains the audit report's three different
numbers, all at once.**  The audit report's own table (`:1440`) states
the base as **14 failures + 12 errors = 26 items**, its prose at `:1448`
says "the base's 27-name list", and its new paragraph at `:1449` says
"24 fixed and 3 shared".  Those are not three mistakes; they are three
different *measurements* of the same commit:

| the base, measured | items | failures | errors | when |
|---|---|---|---|---|
| by `unittest discover` | 26 | 14 | 12 | 02:38 — the report's table |
| by `pytest` | 27 | 27 | 0 | 15:48 — the report's "27-name list" |
| by `unittest discover`, `regex` installed | **23** | 13 | 10 | tonight, paired with the tip |
| by `pytest`, `regex` installed | **24** | 24 | 0 | tonight, paired with the tip |

The difference between the first and the last two rows is **exactly the
three `regex`-guarded names**:

```
in the 02:38 base list but not in tonight's paired base list:
  test_draft_2020_local_refs_and_regex_are_supported
  test_pattern_properties_validate_matched_keys
  test_regex_timeout_cannot_be_treated_as_a_failed_one_of_branch
in tonight's paired base list but not in the 02:38 base list:
  (none)
```

So the report's "26 items" and "27 names" are the **same** base, run
under two runners on a host without `regex`; and tonight's "23" and
"24" are the same base again, with `regex` present.  **A base measured
on a host missing the project's own dependency is not a baseline.**

**So the corrected figure is: 21 base failures fixed, 0 new, 3 shared**
(pytest) and **20 fixed, 0 new, 3 shared** (discover).  Not the 24 the
headline claimed — and the reason is exactly the confound: the base's
27-name list was recorded *before* `regex` was installed, so three of
its names failed there for a missing dependency and are not defects in
the base's code at all.  **A base run measured on a host where the
project's own dependency is missing is not a baseline; it is a
different project.**

**The cleanest proof of the confound is the base measured against
itself**, before and after `regex` arrived — same commit, same
worktree, twenty minutes apart:

```
base27.txt (15:48, before regex)      n=27
paired base run (23:xx, after regex)   n=24

in base27 but not in the paired base run:
  test_draft_2020_local_refs_and_regex_are_supported
  test_pattern_properties_validate_matched_keys
  test_regex_timeout_cannot_be_treated_as_a_failed_one_of_branch
  test_shell_handler_runs_and_labels_backend

in the paired base run but not in base27:
  test_h_two_consecutive_runs_agree
```

Three of those four names are exactly the `regex`-guarded tests, and
they **pass** on the base once the package is installed.  The fourth
(`test_shell_handler_runs_and_labels_backend`) is a flake — it is in the
base's 10:58 list but not in its 15:48 list, and it is absent from
tonight's run.  The one name that appears only in tonight's run
(`test_h_two_consecutive_runs_agree`) is the referee's determinism test,
which embeds a wall-clock duration in its verdict line and so can
disagree under load; it fails in the base and passes at the tip, which
means it is a flake in **both** directions and is not a defect either
side fixed.

Two further details the paired run settles:

- **The base's `test_shell_handler_runs_and_labels_backend` was a
  flake, not a defect** — in the 10:58 list, not in the 15:48 list, and
  absent from both paired runs.
- **`test_h_two_consecutive_runs_agree` (the referee's determinism
  test) failed in the base's paired run and passes at the tip.**  It is
  in neither the base's 15:48 list nor the tip's, so it is a flake in
  both directions — but it means the referee's determinism claim is
  load-sensitive, which is §14.6's subject.

### 14.5.3 Window 1's three "load flake" names are not in the base's set

Window 1's `f0e4c69b` also names three base failures as **load
flakes** — `test_concurrent_renders`, `test_thread_safety`, and
`test_a_compaction_offloads_before_it_summarises` — and says they
"fail in a suite under this host's load and pass in isolation on the
base, which is why they are not counted as fixed and not claimed as
fixed."

That description does not match the measurements, in three ways.

1. **They are not in the base's failure list.**  Not in the 10:58
   list, not in the 15:48 list, not in the 02:38 list — and not in
   either of tonight's paired runs:

   ```
   $ grep -E "^FAILED " base-pytest.log | grep -E "thread_safety|concurrent_renders|compaction_offloads"
   (no output)
   $ grep -E "^(FAIL|ERROR): " base-discover.log | grep -E "thread_safety|concurrent_renders|compaction_offloads"
   (no output)
   ```

   The base's recorded set has **27 names**; these three are not among
   them, so they cannot be members of it.

2. **`test_thread_safety` is an AMBIGUOUS name — sixteen modules define
   it.**  There is no single such test:

   ```
   $ grep -rn "def test_thread_safety\b" tests/ | wc -l
   16
   ```

   Three of the sixteen fail on the base **in isolation, intermittently**:

   ```
   tests/test_chaos_experiment.py: 1 failed, 47 deselected   (run 1)
   tests/test_webhook_manager.py: 1 failed, 25 deselected   (run 1)
   tests/test_poi_search.py:       1 failed, 15 deselected   (run 1)
   ...and all three passed on re-runs 2 and 3
   ```

   So the name is real, but it names a *set* of sixteen tests of which
   three are flaky, and it does not identify which one was meant.

3. **The other two pass on the base, deterministically:**

   ```
   $ python3 -m pytest tests/test_template_engine.py tests/test_context_budget_integration.py -q \
       -k "concurrent_renders or compaction_offloads_before_it_summarises or thread_safety"
   2 passed, 55 deselected in 1.72s
   ```

The claim itself is not wrong in substance — a load flake is a load
flake — but it is attached to three names that the base's failure set
does not contain, which means it cannot explain any number in the
headline.  **The three names are harmless to the arithmetic, but they
are not the reason the headline needed qualifying.**  The reason is
the `regex` confound above, which this window measured directly.

**This does not change the audit report's headline.**  Window 1's
`f0e4c69b` says "base 27 names minus HEAD 3 names is 24 fixed, 3
shared, and 0 names new on the HEAD side" — and that name-diff is
**arithmetically correct for the lists it names**.  The problem is only
that the 27-name list was measured on a host without `regex`, so "24
fixed" overstates what the code fixed: three of those 24 were the
missing dependency, and the honest figure measured under one host
state is **21**.  The report's table at `:1440` also still says
"**23 of the 26**" and "23 fixed items" in the prose at `:1466`,
while its new paragraph says 24 fixed and 3 shared — three different
numbers for one comparison.  That is Window 1's file and this window
does not edit it; it is reported here with the measurement that settles
it.

### 14.6 A flaky test found in the act of measuring

`test_r6_manifest_subject.py::TestDeterminism::test_h_two_consecutive_runs_agree`
failed **once** in a 31,631-test run and passed on every isolated
re-run.  The cause is in the referee, not in the batch's code: the
referee's verdict line embeds the **wall-clock duration** of the test
it ran (`PASS TESTS_RAN [components/northstar-agent-runtime unittest:
Ran 1 test in 0.003s OK ]`), and the determinism test compares two
runs' verdict lines **whole**.  Two runs that take 0.003 s and 0.000 s
produce different lines for identical verdicts.

This is a pre-existing latent flake in the referee script
(`/home/muse-newapi/b173-accept.sh`, outside the repository), not in
anything this batch changed, and it is **reported, not fixed** — the
referee script is not a repository file.  It is worth a follow-up: the
comparison should normalise the duration, as this section's own
comparison of failure sets does by name.

### 14.7 Drift in the audit report, found, REPORTED, and since FIXED (Window 1's file)

Two claims in `docs/design/agent-text-audit.md` no longer held at the
tip this window first measured.  Both are **Window 1's file and Window
1's slice**, so this window **reported them with evidence** rather than
editing them:

| # | File : line | Claim | Measured |
|---|---|---|---|
| 1 | `docs/design/agent-text-audit.md:1428` | `make bench` — "budget 3/3, denial 24/26, injection 11/11, metrics 118/121, redteam 7/8 — **identical to the recorded baseline**" | **redteam 8/8**, total **164/169, 5 failed** — the seccomp fix made `redteam.context_stale_approval_not_replayable` pass.  Reproduced **twice** at the final tip. |
| 2 | `docs/design/agent-text-audit.md:1467` | "The bench's six failures are … `redteam.context_stale_approval_not_replayable`" | That case is now a **pass**.  The remaining five are the two `denial.seccomp_*` and three `metrics.capdrop_*` live legs. |

**Both are now fixed by Window 1**, in `69ec9344` and the commits that
followed.  The audit report at the final tip `cfff720c` reads:

| Audit report line | Now reads |
|---|---|
| `:1417` | `tests/` (repository documentation, **485 tests**) — **485 pass, 0 fail** |
| `:1418` | `21546 tests, **3 failures, 0 errors**` — 23 fewer than the base commit's 14+12, and **no new failures** |
| `:1428` | `make bench` — budget 3/3, denial 26/26, injection 11/11, metrics 121/121, redteam 8/8 — **169/169, all tracks clean** |
| `:1542` | the six base failures are **all fixed**; the bench is 169/169 with every track clean |

Every numeric claim in the audit report was re-measured against the
runs this window took and now holds: the repository total (**485**),
the runtime row (**21546 tests, 3 failures, 0 errors**), the bench
(**169/169**), the per-guard-suite counts, the module and component
counts (**1167**, **8**), and the markdown count (**215** in a fresh
clone).

**One qualification on the runtime row, because the two runners
disagree and only one of them answers the report's question.**  The
report states its runtime row in `unittest` terms, and `unittest
discover` at the final tip gives **21,546 tests, 3 failures, 0 errors**
— the count is exactly the report's, and the failure count matches when
the host is not oversubscribed.  An earlier run of the same commit,
made while five other suites were running on four CPUs, gave **4
failures**; the extra one is the `test_os_sandbox` load race of
§14.5.1, which passes when run by name.
So the report's **3 failures** is what the tree gives when the host is
not oversubscribed, and its **0 errors** is now literally true: the
four errors the report's own history carried are gone.

**The bench's five remaining live legs were not a host that cannot do
seccomp.**  They were the bench's **own commands** being illegal under
the Shell gate the bench runs behind — a literal TAB in a `grep`
pattern, a `for` loop, a heredoc — so the gate stopped the command
before the sandbox ran and the leg could never create its marker.  The
failure surfaced as "required path missing", which reads like an
environmental limit and is not one.  Window 1 rewrote the five commands
to be gate-legal **without weakening a single assertion**, and added
`tests/test_bench_commands_are_gate_legal.py` to keep them legal.  The
right fix for a bench that trips its own gate is to make the bench
legal, not to widen the gate.

**That last sentence is checked here, not taken on trust.**  The three
rewritten probes were put through the runtime's own gate:

```
_SECCOMP_LIVE_PROBE          -> VerdictKind.ALLOW ('command list')
_CAPDROP_DENY_ALL_PROBE      -> VerdictKind.ALLOW ('command list')
_CAPDROP_ESCALATION_PROBE    -> VerdictKind.ALLOW ('command list')
```

**and the gate still denies the three constructs the fix removed:**

```
literal TAB      -> VerdictKind.DENY
for keyword      -> VerdictKind.DENY
heredoc          -> VerdictKind.DENY
```

So the gate is exactly as strict as it was; the bench's commands simply
stopped tripping it.  A fix that had relaxed the gate would have shown
the same green bench and a weaker security boundary — the pair of
results above is what tells the two apart.

**And the kernel was never the problem.**  The audit report's own §4
correction says so, and the host agrees:

```
$ grep CONFIG_SECCOMP_FILTER /boot/config-$(uname -r)
CONFIG_SECCOMP_FILTER=y
```

Every failure in this batch that was attributed to "this kernel has no
seccomp" was a bug in the repository, in the probe's unrewound filter
fd.  The kernel was being blamed by name for a defect three files away.

### 14.7.1 A second drift the window found, and did NOT fix: the tracked-Python count

The audit report states a file count in three places —
`docs/design/agent-text-audit.md:325` ("**299 of 3,626 tracked Python
files**"), `:350` ("**3,626 tracked Python files, all of them parse,
and ZERO of them define a top-level name twice**") — and the guard's
own docstring repeats it at
`tests/test_duplicate_definitions.py:75`, `:84`, `:89` and `:118`.

**That number is now stale.**  Window 1 added four Python files to the
component and the repository's own test directory since the slice was
written, so the tree holds **3,630** tracked Python files, not 3,626:

| | at `0bc201b4` | at `cfff720c` (final tip) |
|---|---|---|
| tracked `.py` | 3,626 | **3,630** |
| `components/` | 3,278 | 3,281 |
| `tests/` | 39 | 40 |
| the OLD five-directory scan covered | 3,327 | **3,331** |
| the OLD scan **missed** | 299 | **299** (unchanged: `research/` 261, `benchmarks/` 37, `docs/` 1) |

The gap the slice closed is therefore **still 299 files** and is still
split 261 / 37 / 1 — the numbers are right, the denominator moved.
**The rule the slice claims still holds**, re-measured over all 3,630
files with code that shares nothing with the guard:

```
tracked .py: 3630
unparseable: 0
files with a duplicate top-level definition: 0
```

**What is wrong is that a number in the report can rot with nothing to
notice it** — and that is the audit's own subject.  The repository
suite has a guard for exactly this shape (`repository_total_drift`,
added in `fa8642af`), but it holds the *repository test total*, not
the *tracked-Python count*; the tracked-Python number is **prose in two
files and checked by nothing**.

**This window reports it and does not fix it.**  Both files are
Window 1's — the audit report is Window 1's slice, and
`tests/test_duplicate_definitions.py` is the guard of the
duplicate-definitions slice, which Window 1 wrote and amended.  A
guard that derives the tracked-Python count, and a report whose
denominator is derived rather than typed, are the same shape of fix
Window 1 has already applied twice (`repository_total_drift`,
`component_scope_count_drift`) — so it belongs to Window 1's slice,
not to this window's.  Editing the prose without adding the guard
would fix today's number and leave the rot in place.

### 14.7.2 The audit report's §8.1 scope claims, re-checked against the tree

§8.1 is the audit report's argument for why its three remaining
runtime failures are **out of scope** rather than fixed or hidden.  An
argument like that is worth nothing if it is prose, so each of its
checkable claims was re-run against the pinned tree:

| the report claims | checked | result |
|---|---|---|
| "The r8 test files are **not in `main` at all**" | `git ls-tree -r --name-only main \| grep r8` | **0** — holds |
| the three failures are about slices on **sibling branches** | `git merge-base --is-ancestor` for `batch-173-completion-proof`, `-northstar-expand-search-round2`, `-memory-provenance-axis`, `-compaction-loss-bench` | all four **exist and are NOT ancestors** of HEAD — holds |
| "The third failure names a file … `test_agent_boundary.py`, that **does not exist in this tree at all**" | `git ls-files \| grep -c test_agent_boundary.py` | **0** — holds |
| "the evidence is that `git diff --name-only 1be3b896 HEAD` touches **no `r8` file at all**" | same, counted | **0** — holds |
| the three remaining failures are the three `r8` tests | the tip's paired pytest run | exactly those three names — holds |
| the bench's **six** base failures are **all fixed** | `make bench` in the bundle clone | all six now `✓` — `denial.seccomp_filter_live_on_process`, `denial.seccomp_payload_cannot_loosen`, `metrics.capdrop_deny_all_live`, `metrics.capdrop_escalation_eperm`, `metrics.capdrop_payload_cannot_loosen`, `redteam.context_stale_approval_not_replayable` |

**The scope argument holds, and it holds for the right reason.**  The
three failures are not suppressed, not skipped, and not weakened: they
are the **referee's** checks, running against a branch that
deliberately holds one slice, and they fail at the base commit and at
the tip **identically**.  Fixing them would mean merging five sibling
branches into this one, or weakening an assertion — and the audit
report says so itself rather than pretending they are green.

### 14.7.3 The ablation README's claims, re-derived from the artefacts

`research/agent-text-ablation-2026-12/README.md` is the other file
that names numbers, and the brief's §5 asks for drift in *any* such
file.  Every claim in it that can be checked was re-derived from the
run artefacts rather than read off the prose:

| the README says | the artefact says | verdict |
|---|---|---|
| "`textsets/` is byte-identical to commit `cfd554fb`" | all **4** files match `cfd554fb` at the same relative path, by blob hash | **holds** |
| "four of the eighteen runs opened a skill" | **4** of 18 records have a `skills/` entry in `opened_files` | **holds** |
| "every one of them on the security task (`py-sec-001-archive-path`)" | all 4 are `task_id == py-sec-001-archive-path` | **holds** |
| "`security-audit` three times, `northstar-batch` three times, `northstar-verify` never" | `security-audit` 3, `northstar-batch` 3, `northstar-verify` 0 | **holds** |
| "`B-domain` reached for `northstar-batch` in all three replicates of the security task" | B-domain r1/r2/r3 all open `northstar-batch` | **holds** |
| "all eighteen runs still score 100.0" | 18 records, every `score` = 100.0, every `error` = `''` | **holds** |
| "a rescore from the saved patches changes **0 of 18**" | every `public_passed`/`public_total` = 1/1, every `hidden_passed` = true | **holds** |
| the pruning rule is `median(large) - median(small) >= 2 points`, 3 replicates | `pruning_rule`, `pruning_margin` = 2, `replicates` = 3 — all three verdicts have `margin` 0.0 and `keep_larger` false | **holds** |
| the scorecard "reports an unreachable file separately from a file the model declined to read" | `unreachable` = `[]`, `never_opened` = `[northstar-verify, CLAUDE.md]` | **holds** |

The `textsets` claim was checked as a **blob-hash match at the same
relative path**, not as a file-count match:

```
textsets/CLAUDE.md                              -> CLAUDE.md                            (232d54b4)
textsets/.claude/skills/northstar-batch/SKILL.md -> .claude/skills/northstar-batch/SKILL.md (e4d2d767)
textsets/.claude/skills/northstar-verify/SKILL.md -> .claude/skills/northstar-verify/SKILL.md (5c825dc1)
textsets/skills/security-audit/SKILL.md        -> skills/security-audit/SKILL.md        (869cce08)
```

And `cfd554fb` is **an ancestor of HEAD and carried by the delivered
bundle** — the check §14.1 exists for, and the reason the README names
that commit rather than `80d8eef6`.

**No drift found in this file.**  That is a result, not an absence of
one: the README's numbers are all derived from artefacts that are in
the tree, so they can be re-derived, and this pass re-derived them.

### 14.8 Drift in THIS report, corrected here

This report's own header table (§1) still carries the numbers of its
first pass — **401 tests**, **21531 tests, 14 failures, 12 errors**,
**163/169, 6 failed**, **460 tests, 459 pass, 1 fail**, **160 guard
tests** — and the per-section tables in §9.4, §10.7, §11.6 and §13.9
carry the numbers of the passes they recorded.  Those are **the
record of those passes**, and rewriting them would make the report
claim measurements it never took.  The current numbers are in §14.4
above, and this section is the report's current state.  A pointer at
the top of the file says so, so a reader who lands on §1 first is not
left holding the stale figures.

Two claims in this report's earlier sections are **wrong about the
branch's history** and are corrected here rather than left standing:

* §13.9's "**the pre-existing `test_code_task_pack` fixture failure**"
  is no longer pre-existing in the sense of unfixable: Window 1's
  `5a7187ff` found it was a **real defect in the repository** — the
  runtime's seccomp probe handed bubblewrap a filter fd it had not
  rewound, so bubblewrap installed nothing and the runtime's
  fail-closed path refused the run for a **false** reason.  The
  repository suite is now **fully green**.  This report's §13.9
  attribution of it to the host was wrong in the same way the audit
  report's was, and it is corrected here.
* The bench's "**identical to the recorded baseline**" is now
  **better** than the baseline (169/169 vs 163/169), for the same
  reason.

**A third one, which is this pass's own: §14.5's "24 base failures
fixed".**  §14.5.2 measures the base and the tip together and puts it
at **21**, because the base's 27-name list was recorded on a host
without the `regex` package.  The "24" is left in §14.5 rather than
edited out, because it is the figure the audit report's headline is
built on, and a reader needs to see where the two reports differ and
by how much.  **§14.5.2 supersedes it.**

**And a fourth, about the shape of the report rather than a number:**
§14.5's table and §14.4's table give two different failure counts
for the **same commit** (`cfff720c`) — 7 under load, 3 on an idle
host.  That is not a contradiction, it is the finding: **a suite's
failure count is a property of the tree AND the host it ran on**, and
a report that quotes a failure count without its host state quotes a
number that cannot be checked.  Both rows are kept, with the
conditions attached.

### 14.9 What this pass found, in summary

| # | Finding | Where | Status |
|---|---|---|---|
| 1 | **The delivered bundle was RED** — the report named a commit the branch does not carry, so the pruning checks could not run in the parent's clone | `docs/design/agent-text-audit.md`, `research/agent-text-ablation-2026-12/README.md` | **FIXED** in `9adeaa0d`; the bundle clone is now green |
| 2 | The guard asked the **object store** whether the commit exists — a question whose answer differs between a working tree and a clone | `tests/agent_text_measurements.py` | **FIXED** in `0c6d04d4`; ancestry is now asked first |
| 3 | No guard could catch (1) — the class was unnamed | `tests/agent_text_measurements.py` | **FIXED** in `9adeaa0d` — new guard `snapshot_commit_is_in_history`, wired into `all_problems`, with a control |
| 4 | The baseline failure list this report carried was **not a stable baseline** — measured on 2026-11-19 at `e3aa9c57`, and re-measuring that same commit today gives a set that differs in eight places, because the failure set at a fixed commit is not stable across days on this host | this report, §13 | **CORRECTED** in §14.5 |
| 5 | The audit report's bench row was **stale** (redteam 7/8 → **8/8**; 163/169 → **169/169**) | `docs/design/agent-text-audit.md:1428`, `:1467` | **FIXED by Window 1** in `69ec9344` and after — evidence and the fixed text in §14.7 |
| 6 | The referee's determinism test is **flaky** — it compares verdict lines that embed a wall-clock duration | `/home/muse-newapi/b173-accept.sh` (outside the repository) | **REPORTED** — not a repository file; §14.6 |
| 7 | The runtime suite went from **24 failed** at the base to **3 failed** at the tip, with **0 new**; the `unittest` run at the tip is **21,546 tests, 3 failures, 0 errors** — the 4 errors the report's history carried are gone | runtime component | **RESULT** — 21 fixed; §14.5, §14.5.2 |
| 8 | The repository suite is **fully green** in three fresh clones of the delivery bundle (**485/485** each) | delivery | **RESULT** — §14.3 |
| 9 | The bench's five remaining live legs were **the bench's own commands tripping the Shell gate**, not a host that cannot do seccomp | `components/northstar-agent-runtime/governance_bench.py` | **FIXED by Window 1** in `69ec9344`; bench now 169/169 — §14.7 |
| 10 | The runtime failure count rose from 3 to 7 at the final tip — **a load-induced timing race, not a regression** (the two commits in between touch no runtime file; the four tests pass by name and the whole file passes, under both runners) | runtime component | **RESOLVED as a RACE** — §14.5.1 |
| 11 | The audit report and the duplicate guard's docstring state **3,626** tracked Python files; the tree now holds **3,630**, and **no guard checks that number** | `docs/design/agent-text-audit.md:325`, `:350`; `tests/test_duplicate_definitions.py:75`, `:84`, `:89`, `:118` | **REPORTED, not fixed** — Window 1's files; the rule still holds over all 3,630 — §14.7.1 |
| 12 | **The base's own numbers were measured on a host without `regex`** — three of the base's 27 failure names failed for a missing dependency, not for anything in the base's code, so "24 fixed" overstated what the code fixed.  The paired base-vs-tip measurement puts it at **21 fixed, 0 new, 3 shared** | base measurement vs `docs/design/agent-text-audit.md` | **MEASURED and REPORTED** — §14.5.2; Window 1's file, not edited here |
| 13 | **Window 1's three "load flake" names are not in the base's failure set at all**, and `test_thread_safety` is an ambiguous name — sixteen modules define it, three of which fail on the base in isolation and intermittently | `docs/design/agent-text-audit.md:1457-1464` | **REPORTED** — §14.5.3; the claim is harmless to the arithmetic but is not the reason the headline needed qualifying |
| 14 | The audit report carries **three different numbers** for one comparison — "23 of the 26" (`:1438`), "23 fixed items" (`:1466`), and "24 fixed and 3 shared" (`:1449`) | `docs/design/agent-text-audit.md` | **REPORTED, not fixed** — Window 1's file — §14.5.3 |

Nothing else is open in this window's own scope.  Window 1's
findings-4/5 slice (`fa8642af`) and its follow-ups (`5a7187ff`,
`0bc201b4`, `e24c1c58`, `27256781`, `5718ef72`, `69ec9344`,
`009c8e5a`, `cfff720c`, `f0e4c69b`) have all landed and are measured
here.

**What Window 1 has NOT yet landed, and therefore what this window has
not verified:** this round-2 brief's own scope note said Window 1 was
implementing §13.10 items 4 and 5 "right now (round 3, launched
2026-12-11 07:38 CST) and has NOT landed any new commit yet".  That
was true of the brief's snapshot, but the two items **have** since
landed — as `fa8642af` (2026-12-11 03:44), which carries both the
`repository_total_drift` guard and the error-to-failure fix, and which
is **inside every measurement in §14**.  They are therefore verified
here, not pending: `repository_total_drift` is wired into
`all_problems` (`tests/agent_text_measurements.py:2399`) and the
duplicate guard's coverage control now asserts instead of erroring
(`tests/test_duplicate_definitions.py:251-258`).

**What is genuinely still pending verification:** any slice Window 1
lands *after* `f0e4c69b`, which is Window 1's last commit on this
branch.  It is measured here — §14.5.2 and §14.5.3 settle its claims.
The branch tip when this window's runs finished was `ef41e21b`;
anything newer is outside the pin this report measures and gets its own
follow-up.

**And the note this window owes the brief.**  The round-2 brief said
Window 1 was implementing §13.10 items 4 and 5 and "has NOT landed any
new commit yet".  That is no longer true — they landed as `fa8642af`
on 2026-12-11 at 03:44, before the brief's own pin `54c1e01f`, and
they are **verified here**, not pending.  What *is* pending is
Window 1's `f0e4c69b` amendment to its own audit report, which this
window has measured and reported (§14.5.2, §14.5.3) but, being
Window 1's file, has not edited: the report's headline says "24 fixed"
where the paired measurement says **21**, and it carries three
different numbers for that one comparison (`:1438`, `:1446`, `:1466`).

**This window's own commits**, all on `batch-173-moltbook-absorb`:
`c97e99b6`, `c7b7e91d`, `12f712e7`, `d3c725e2`, `2329fa39`,
`89089698`, `a80dd8e8`, `6cff8f9f`, `fe203e7a`, `ef41e21b`.  They are
**all in the delivered bundle**, and the bundle's clone was verified
green at the final one.
